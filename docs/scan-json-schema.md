# scan --json schema（v2 契约）
顶层：JSON 数组。元素仅三字段：{"id": string, "sev": string, "msg": string}。
sev 取值：PASS / FAIL / WARN / INFO（UNSUPPORTED 映射为 FAIL）。
空结果：[]。stdout 纯 JSON，诊断走 stderr。退出码：0 无 FAIL，2 有 FAIL，1 错误。
兼容策略：字段只增不改义；新增字段须升 schema 版本并更新本文。
