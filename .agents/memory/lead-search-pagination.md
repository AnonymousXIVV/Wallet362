---
name: Lead search pagination bug
description: fetchAllLeads in the pre-built frontend checked result.hasMore (camelCase) but the PHP backend only returned has_more (snake_case), so pagination always broke after page 1.
---

## The rule
`leads_list.php` must return BOTH `has_more` (snake_case) AND `hasMore` (camelCase) in its JSON response. The frontend `fetchAllLeads` loop checks `result.hasMore` exclusively.

**Why:** The admin app's `fetchAllLeads` in `adminApi.js` uses camelCase: `if (!result.hasMore || batch.length === 0) break;`. Without `hasMore`, the loop always exited after page 1, loading at most 500 leads regardless of total count.

**How to apply:** Any time the leads list endpoint response shape is modified, ensure both keys stay in sync. The fix was a single line: `'hasMore' => $hasMore` alongside the existing `'has_more' => $hasMore`.

## Related constraint
Max limit raised from 500 → 10000 per page. Frontend hardcodes `pageSize=500` so changing the cap only helps if the frontend is also updated, but raising the ceiling is safe and future-proof.
