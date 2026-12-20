-- Apply after the API has initialized the hotel schema. Use a new LOGIN role,
-- distinct from the API owner and without memberships or elevated privileges.
GRANT SELECT (id,schema_version) ON hotel_instance TO daydream_builder;
GRANT SELECT(id,enabled,creator), UPDATE(builder_lock) ON traveler TO daydream_builder;
GRANT SELECT(id,owner_id,source,origin,current_digest), UPDATE(builder_lock) ON dream TO daydream_builder;
GRANT SELECT, UPDATE(builder_lock) ON forge_policy, forge_permission TO daydream_builder;
GRANT SELECT ON sdk_policy,sdk_group_role,sdk_membership,sdk_dream_rule,app_member TO daydream_builder;
GRANT SELECT (target,cap,status) ON sdk_access TO daydream_builder;
GRANT SELECT, UPDATE(status,phase,lease,claimed,finished,attempt,digest) ON build_job TO daydream_builder;
GRANT SELECT(dream_id,digest,revision,signature,revoked),
 INSERT(dream_id,digest,revision,sdk,version,manifest,signature) ON edition TO daydream_builder;
GRANT SELECT, INSERT, UPDATE(hash,content) ON build_source TO daydream_builder;
