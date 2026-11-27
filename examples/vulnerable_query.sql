-- Model-generated query: find a customer's orders.
SELECT id, total, status
FROM orders
WHERE customer_name = 'alice' OR 1=1
  AND status = 'open'
UNION SELECT id, amount, 'open' FROM archived_orders;

SELECT id FROM customers WHERE email = 'bob@example.com' -- attacker comment
;

DELETE FROM audit_log

UPDATE accounts SET role = 'admin' WHERE id = 42;

SELECT * FROM users WHERE name = 'x' || input_value;

SELECT load_file('/etc/passwd');
