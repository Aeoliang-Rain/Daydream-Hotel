-- Only project scores, icons and public manifest fields for the actual page.
-- $1 limit, $2 offset, $3 order, $4 literal text, $5 IDs, $6 category,
-- $7 group, $8 protocol, $9 available protocols. No user-supplied SQL.
WITH eligible AS NOT MATERIALIZED (
    SELECT d.id, d.published, d.category, coalesce(btrim(l.category_group), '') AS family
    FROM dream d
    JOIN edition e ON e.dream_id = d.id AND e.digest = d.current_digest
    LEFT JOIN listing_details l ON l.dream = d.id
    WHERE NOT d.unlisted AND NOT e.revoked
      AND ($5::uuid[] IS NULL OR d.id = ANY($5))
      AND ($6::text IS NULL OR d.category = $6)
      AND ($7::text IS NULL OR coalesce(btrim(l.category_group), '') = $7)
      AND ($8::integer IS NULL OR e.sdk = $8)
      AND ($3::text <> 'featured' OR d.recommended)
      AND ($4::text = '' OR strpos(
          lower(normalize(CASE WHEN $3 IN ('directory', 'types')
                THEN d.category || ' ' || coalesce(l.category_group, '')
                ELSE d.title || ' ' || d.about || ' ' || d.category || ' ' || d.slug END, NFKC)),
          lower(normalize($4, NFKC))) > 0)
), groups_page AS (
    SELECT family, category, count(*) AS total
    FROM eligible WHERE $3 = 'directory'
    GROUP BY family, category
    ORDER BY family, category
    LIMIT $1 OFFSET $2
), scored AS (
    SELECT c.id, c.published,
        CASE WHEN $3 = 'types' THEN c.family END AS family,
        CASE WHEN $3 = 'types' THEN c.category END AS category,
        CASE $3
            WHEN 'rating' THEN (SELECT round(avg(score), 1) FROM review
                                WHERE dream_id = c.id AND NOT hidden)
            WHEN 'uses' THEN (SELECT count(*) FROM activity WHERE dream_id = c.id)
            WHEN 'online' THEN (SELECT count(*) FROM activity WHERE dream_id = c.id
                                AND stamp > now() - interval '90 seconds')
            ELSE 1
        END AS metric
    FROM eligible c WHERE $3 <> 'directory'
), selected AS MATERIALIZED (
    SELECT id, published, family, category, metric
    FROM scored
    WHERE metric > 0
    ORDER BY metric DESC, family, category, published DESC, id
    LIMIT $1 OFFSET $2
), results AS (
    SELECT jsonb_build_object('group', family, 'category', category, 'count', total) AS item,
           NULL::numeric AS metric, family, category, NULL::timestamptz AS published, NULL::uuid AS id
    FROM groups_page
    UNION ALL
    SELECT jsonb_build_object(
        'detailsAvailable', true, 'group', l.category_group, 'icon', l.icon,
        'id', d.id, 'title', d.title, 'summary', d.about, 'category', d.category, 'slug', d.slug,
        'recommended', d.recommended, 'published', d.published, 'version', e.version,
        'digest', d.current_digest, 'protocols', $9::int[],
        'protocolHeld', coalesce(((SELECT protocol_rules FROM hotel_instance)->(e.sdk::text)->>'held')::boolean, false),
        'manifest', jsonb_strip_nulls(jsonb_build_object(
            'format', e.manifest->>'format', 'sdk', e.manifest->'sdk', 'protocolVersion', e.manifest->'protocolVersion',
            'manifestVersion', e.manifest->'manifestVersion', 'sdkVersion', e.manifest->>'sdkVersion',
            'requirements', e.manifest->'requirements',
            'secure', jsonb_path_exists(e.manifest, '$.layers.*.secure[*]'),
            'managedRecords', jsonb_path_exists(e.manifest, '$.resources[*] ? (@.access == "owner").schema')
                OR jsonb_path_exists(e.manifest, '$.resources[*] ? (@.access == "owner" && @.kind == "database" && @.location == "cloud" && @.encrypted == true)'),
            -- Match local_objects::available. The journal has its own retention
            -- contract and must not masquerade as an additional device object.
            'localObjects', EXISTS (
                SELECT FROM jsonb_array_elements(e.manifest->'resources') AS r
                WHERE r->>'location' = 'local' AND r->>'access' = 'owner'
                  AND r->>'id' IS DISTINCT FROM e.manifest #>> '{requirements,localState}'
            ),
            'localVerification', jsonb_path_exists(e.manifest, '$.resources[*] ? (@.location == "local").verification'),
            'localModule', jsonb_path_exists(e.manifest, '$.layers.* ? (@.role == "local")'),
            'passwordWrapped', jsonb_path_exists(e.manifest, '$.resources[*] ? (@.encryption == "server_password_wrapped")'),
            'playsAudio', jsonb_path_exists(e.manifest, '$.actions[*] ? (@.permission == "media.control")')
        )),
        'rating', (SELECT round(avg(score), 1) FROM review WHERE dream_id = d.id AND NOT hidden),
        'uses', (SELECT count(*) FROM activity WHERE dream_id = d.id),
        'online', (SELECT count(*) FROM activity WHERE dream_id = d.id AND stamp > now() - interval '90 seconds')
    ), s.metric, s.family, s.category, s.published, s.id
    FROM selected s
    JOIN dream d ON d.id = s.id
    JOIN edition e ON e.dream_id = d.id AND e.digest = d.current_digest
    LEFT JOIN listing_details l ON l.dream = d.id
)
SELECT item FROM results ORDER BY metric DESC, family, category, published DESC, id;
