// A single conditional statement serializes admission across isolates.
// No write on refusal. Retain conservative reservations through UTC midnight.
export const daily = {writes:30,reserved:10_000_000};
export const stage = {writes:3,reserved:1_000_000};
export function budgetSql(limits:typeof daily) {
  return `INSERT INTO cost_lab_budget(id,day,writes,reserved)
 VALUES (1,date('now'),1,?1)
 ON CONFLICT(id) DO UPDATE SET
 day=excluded.day,
 writes=CASE WHEN day<excluded.day THEN 1 ELSE writes+1 END,
 reserved=CASE WHEN day<excluded.day THEN excluded.reserved ELSE reserved+excluded.reserved END
 WHERE day<excluded.day OR
 (day=excluded.day AND writes<${limits.writes} AND reserved+excluded.reserved<=${limits.reserved})
 RETURNING writes,reserved,day`;
}
export const claimSql = budgetSql(daily);

export async function claimBudget(db:D1Database, reserve:number) {
  return db.prepare(claimSql).bind(reserve).first<{writes:number;reserved:number;day:string}>();
}
