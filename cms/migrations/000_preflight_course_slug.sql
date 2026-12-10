-- E15-B02.3 / Staging only / read-only preflight
-- Run against the D1 database bound to ispl-cms-staging.
-- Expected: duplicate_slug query returns zero rows.
-- Do not apply the migration until the results have been reviewed.
SELECT slug, COUNT(*) AS duplicate_count
FROM courses
GROUP BY slug
HAVING COUNT(*) > 1
ORDER BY duplicate_count DESC, slug;
SELECT COUNT(*) AS total_courses,
       COUNT(DISTINCT slug) AS distinct_slugs,
       SUM(CASE WHEN slug IS NULL OR TRIM(slug) = '' THEN 1 ELSE 0 END) AS blank_slugs
FROM courses;
SELECT name, sql
FROM sqlite_master
WHERE type = 'index' AND tbl_name = 'courses'
ORDER BY name;
