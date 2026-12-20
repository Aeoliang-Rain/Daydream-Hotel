package org.daydream.nativeapp;

import android.Manifest;
import android.app.*;
import android.content.*;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.Build;
import android.service.notification.StatusBarNotification;
import java.util.Map;
import org.json.JSONArray;
import org.json.JSONObject;

/** Private, inexact local alarms. No network, guest code or account secret
 * is needed to wake up. The launcher still verifies the sealed shortcut. */
public final class ReminderReceiver extends BroadcastReceiver {
    private static final String CHANNEL="dream-reminders";
    private static final String ALARM="org.daydream.nativeapp.REMINDER";
    private static final int FLAGS=PendingIntent.FLAG_IMMUTABLE|PendingIntent.FLAG_UPDATE_CURRENT;
    private static SharedPreferences store(Context c){
        return c.getSharedPreferences("private-reminders",Context.MODE_PRIVATE);
    }
    private static boolean permitted(Context c) {
        NotificationManager n=c.getSystemService(NotificationManager.class);
        if(n==null||!n.areNotificationsEnabled())return false;
        n.createNotificationChannel(new NotificationChannel(CHANNEL,"梦境提醒",NotificationManager.IMPORTANCE_DEFAULT));
        NotificationChannel channel=n.getNotificationChannel(CHANNEL);
        return channel!=null&&channel.getImportance()!=NotificationManager.IMPORTANCE_NONE;
    }
    private static PendingIntent alarm(Context c,String id){
        Intent fire=new Intent(c,ReminderReceiver.class).setAction(ALARM)
            .setData(Uri.parse("daydream-internal://reminder/"+id));
        return PendingIntent.getBroadcast(c,0,fire,FLAGS);
    }
    private static void schedule(Context c,JSONObject record)throws Exception {
        long at=record.getLong("at")*1000;
        if(at<=System.currentTimeMillis())throw new IllegalArgumentException();
        c.getSystemService(AlarmManager.class).setAndAllowWhileIdle(
            AlarmManager.RTC_WAKEUP,at,alarm(c,record.getString("id")));
    }
    private static boolean deliver(Context c,JSONObject item)throws Exception {
        if(!permitted(c))return false;
        String id=item.getString("id");
        Intent launch=new Intent(c,HotelActivity.class).setAction("org.daydream.nativeapp.OPEN_DREAM")
            .setData(Uri.parse("daydream-internal://open/"+id)).putExtra("route",item.getString("sealed"));
        PendingIntent click=PendingIntent.getActivity(c,0,launch,FLAGS);
        Notification summary=new Notification.Builder(c,CHANNEL)
            .setSmallIcon(c.getApplicationInfo().icon).setContentTitle("白日梦酒店 · 新提醒")
            .setVisibility(Notification.VISIBILITY_PUBLIC).build();
        Notification notice=new Notification.Builder(c,CHANNEL)
            .setSmallIcon(c.getApplicationInfo().icon).setContentTitle("白日梦酒店 · 新提醒")
            .setContentText("酒店 · 旅者 · 梦境　"+item.getString("origin"))
            .setVisibility(Notification.VISIBILITY_PRIVATE).setPublicVersion(summary)
            .setAutoCancel(true).setContentIntent(click).build();
        String tag=item.getString("owner")+":"+item.getString("app")+":"+id;
        c.getSystemService(NotificationManager.class).notify(tag,1,notice);
        return true;
    }
    static synchronized String execute(HotelActivity c,String raw)throws Exception {
        if(!"traveler".equals(BuildConfig.PRODUCT)||c==null)return null;
        JSONObject j=new JSONObject(raw);
        String op=j.getString("op");
        if(op.equals("permission")||op.equals("status")){
            boolean allowed=permitted(c);
            if(!allowed&&op.equals("permission")&&Build.VERSION.SDK_INT>=33&&
                c.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)!=PackageManager.PERMISSION_GRANTED){
                c.runOnUiThread(()->c.requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS},64));
            }
            String status=allowed?"AUTHORIZED":"SYSTEM_DENIED";
            return new JSONObject().put("instant",status).put("scheduled",status).toString();
        }
        SharedPreferences prefs=store(c);
        String owner=j.getString("owner"),app=j.optString("app");
        if(op.equals("clear")||op.equals("cancel")||op.equals("listScheduled")){
            JSONArray items=new JSONArray();
            for(Map.Entry<String,?> pair:prefs.getAll().entrySet()){
                JSONObject row=new JSONObject((String)pair.getValue());
                if(!owner.equals(row.getString("owner"))||(!app.isEmpty()&&!app.equals(row.getString("app"))))continue;
                String id=pair.getKey();
                if(op.equals("listScheduled")){
                    items.put(new JSONObject().put("id",id).put("at",row.getLong("at")));
                }else if(op.equals("clear")||id.equals(j.getString("id"))){
                    if(!prefs.edit().remove(id).commit())return null;
                    c.getSystemService(AlarmManager.class).cancel(alarm(c,id));
                }
            }
            if(op.equals("clear")){
                NotificationManager manager=c.getSystemService(NotificationManager.class);
                String prefix=owner+":"+(app.isEmpty()?"":app+":");
                for(StatusBarNotification n:manager.getActiveNotifications())
                    if(n.getTag()!=null&&n.getTag().startsWith(prefix))manager.cancel(n.getTag(),n.getId());
            }
            return new JSONObject().put("items",items).toString();
        }
        if(!permitted(c))return null;
        String target=j.getString("target");
        j.remove("target");
        j.put("sealed",HotelActivity.sealReminder(target));
        if(!j.has("sealed"))return null;
        if(op.equals("scheduled")){
            String id=j.getString("id");
            if(prefs.getAll().size()>=128||!prefs.edit().putString(id,j.toString()).commit())return null;
            try{schedule(c,j);}catch(Exception e){prefs.edit().remove(id).commit();return null;}
            return new JSONObject().put("id",id).put("scheduled",true).put("at",j.getLong("at")).toString();
        }
        return deliver(c,j)?"{\"sent\":true}":null;
    }
    @Override public void onReceive(Context c,Intent intent){
        if(!"traveler".equals(BuildConfig.PRODUCT))return;
        synchronized(ReminderReceiver.class){
            SharedPreferences prefs=store(c);
            if(Intent.ACTION_BOOT_COMPLETED.equals(intent.getAction())||Intent.ACTION_MY_PACKAGE_REPLACED.equals(intent.getAction())){
                for(Map.Entry<String,?> entry:prefs.getAll().entrySet()){
                    try{schedule(c,new JSONObject((String)entry.getValue()));}
                    catch(Exception ignored){prefs.edit().remove(entry.getKey()).apply();}
                }
            }else if(ALARM.equals(intent.getAction())&&intent.getData()!=null){
                String id=intent.getData().getLastPathSegment();
                if(id==null)return;
                String row=prefs.getString(id,null);
                if(row==null||!prefs.edit().remove(id).commit())return;
                try{deliver(c,new JSONObject(row));}catch(Exception ignored){}
            }
        }
    }
}
