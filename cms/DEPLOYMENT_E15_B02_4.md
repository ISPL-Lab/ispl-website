# E15-B02.4 — Staging deployment and acceptance

## Scope
- Branch: `ispl-cms-staging`
- Worker: `cms/worker/index.js`
- Target: `ispl-cms-staging.karlyu.workers.dev`
- Never deploy to production `ispl.tw` or merge `main` during acceptance.
- Preserve USB authentication and global logout behavior.

## Preflight (D1 staging database only)
1. Confirm backup or export of the staging D1 database.
2. Run `PRAGMA index_list('courses');` and confirm the index `sqlite_autoindex_courses_2` has `unique=1`.
3. Run `PRAGMA index_info('sqlite_autoindex_courses_2');` and confirm it indexes `slug`.
4. Run `SELECT slug, COUNT(*) FROM courses GROUP BY slug HAVING COUNT(*) > 1;` and confirm zero rows.
5. **Do not run** `cms/migrations/001_unique_course_slug.sql` if `slug` is already unique.

## Deployment
1. In Cloudflare Workers & Pages open **ispl-cms-staging**.
2. Confirm the D1 binding name is `DB` and secret `LOGIN_PEPPER` exists. Never paste secret values into GitHub or chat.
3. Deploy the exact GitHub staging file `cms/worker/index.js` to **staging only**.
4. Do not replace the existing local USB Key Agent or its key material.

## Acceptance
- GET `/health`: 200, database connected, production=false.
- Logged out GET `/admin/courses`: redirect to `/login`.
- Logged out GET `/api/admin/courses`: 401.
- USB login: insert key, sign, remove key, complete login.
- GET `/admin/courses`: current courses visible.
- POST `/api/admin/courses` without CSRF: 403.
- Add a test course with a fresh slug; expect 201, active=1, new UUID.
- Repeat the same slug; expect 409, existing record unchanged.
- Log out; confirm GET `/api/admin/courses` returns 401.
- Verify existing course records remain intact.
- Record PASS/FAIL and any response status codes; do not mark untested items PASS.

## Rollback
- Restore the previous Cloudflare staging Worker deployment if regressions occur.
- Do not roll back production or remove existing courses.
- Test course records should be retained and may later be deactivated; no delete route is provided.

## Limitations
- GitHub changes do not deploy automatically unless a separate deployment integration is configured.
- This repository does not currently include a verified Cloudflare deployment workflow.
- No D1 schema migration is required for course creation if `slug` already has UNIQUE constraint.
