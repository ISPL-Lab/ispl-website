-- E15-B02.3 / Staging only
-- PRECONDITION: run 000_preflight_course_slug.sql and confirm no duplicate slugs.
-- This is additive and does not delete or rewrite any existing courses.
-- Run only in the staging D1 database after a backup.
CREATE UNIQUE INDEX IF NOT EXISTS idx_courses_slug_unique ON courses(slug);
