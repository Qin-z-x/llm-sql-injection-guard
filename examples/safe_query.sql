SELECT id, total, status
FROM orders
WHERE customer_id = ?
  AND status = ?
  AND created_at >= ?;
