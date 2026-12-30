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
    static final int REQUEST=64;
    private static final java.util.concurrent.atomic.AtomicReference<HotelActivity> pending =
        new java.util.concurrent.atomic.AtomicReference<>();
    static void finishRequest(HotelActivity c){pending.compareAndSet(c,null);}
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
        String tag=item.getString("owner")+":"+item.getString("app")+":"+item.getString("category")
            +":"+item.getString("kind")+":"+item.getString("basis")+":"+id;
        c.getSystemService(NotificationManager.class).notify(tag,1,notice);
        return true;
    }
    private static boolean matches(JSONObject query,String owner,String app,String category,String kind,String basis,String id) {
        if(!owner.equals(query.optString("owner"))||
           query.has("app")&&!app.equals(query.optString("app"))||
           query.has("category")&&!category.equals(query.optString("category"))||
           query.has("basis")&&!basis.equals(query.optString("basis"))||
           query.has("id")&&!id.equals(query.optString("id")))return false;
        if(!query.has("kinds"))return true;
        JSONArray kinds=query.optJSONArray("kinds");
        for(int index=0;kinds!=null&&index<kinds.length();index++)
            if(kind.equals(kinds.optString(index)))return true;
        return false;
    }
    static synchronized String execute(HotelActivity c,String raw)throws Exception {
        if(!"traveler".equals(BuildConfig.PRODUCT)||c==null)return null;
        JSONObject j=new JSONObject(raw);
        String op=j.getString("op");
        if(op.equals("permission")||op.equals("status")){
            boolean allowed=permitted(c);
            boolean missing = !allowed && Build.VERSION.SDK_INT>=33 &&
                c.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)!=PackageManager.PERMISSION_GRANTED;
            SharedPreferences prompts=c.getSharedPreferences("notification-prompts",Context.MODE_PRIVATE);
            if(missing&&op.equals("permission")&&pending.compareAndSet(null,c)){
                c.runOnUiThread(()->{
                    if(pending.get()!=c||c.isFinishing()||c.isDestroyed()){finishRequest(c);return;}
                    try {
                        prompts.edit().putBoolean("requested",true).apply();
                        c.requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS},REQUEST);
                    }catch(RuntimeException denied){finishRequest(c);}
                });
            }
            String status=allowed?"AUTHORIZED":pending.get()==c?"SYSTEM_PENDING":
                missing&&(!prompts.getBoolean("requested",false)||
                    c.shouldShowRequestPermissionRationale(Manifest.permission.POST_NOTIFICATIONS))?
                    "SYSTEM_PROMPT":"SYSTEM_DENIED";
            return new JSONObject().put("instant",status).put("scheduled",status).toString();
        }
        SharedPreferences prefs=store(c);
        if(op.equals("clear")||op.equals("cancel")||op.equals("listScheduled")){
            JSONArray items=new JSONArray();
            for(Map.Entry<String,?> pair:prefs.getAll().entrySet()){
                JSONObject row=new JSONObject((String)pair.getValue());
                String id=pair.getKey();
                if(!matches(j,row.getString("owner"),row.getString("app"),row.getString("category"),
                        row.getString("kind"),row.getString("basis"),id))continue;
                if(op.equals("listScheduled")){
                    items.put(new JSONObject().put("id",id).put("at",row.getLong("at")));
                }else if(op.equals("clear")||id.equals(j.getString("id"))){
                    if(!prefs.edit().remove(id).commit())return null;
                    c.getSystemService(AlarmManager.class).cancel(alarm(c,id));
                }
            }
            if(op.equals("clear")||op.equals("cancel")){
                NotificationManager manager=c.getSystemService(NotificationManager.class);
                for(StatusBarNotification n:manager.getActiveNotifications()){
                    if(n.getTag()==null)continue;
                    String[] parts=n.getTag().split(":",-1);
                    if(parts.length==6&&matches(j,parts[0],parts[1],parts[2],parts[3],parts[4],parts[5]))
                        manager.cancel(n.getTag(),n.getId());
                }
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
