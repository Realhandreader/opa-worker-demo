-- One-time upgrade of the original 3-write schema. Preserve the current UTC counters.
ALTER TABLE cost_lab_budget RENAME TO cost_lab_budget_before_test;
CREATE TABLE cost_lab_budget (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  day TEXT NOT NULL,
  writes INTEGER NOT NULL CHECK (writes BETWEEN 1 AND 30),
  reserved INTEGER NOT NULL CHECK (reserved BETWEEN 1 AND 10000000)
);
INSERT INTO cost_lab_budget (id,day,writes,reserved)
SELECT id,day,writes,reserved FROM cost_lab_budget_before_test;
