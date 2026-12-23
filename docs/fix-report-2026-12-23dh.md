# fix-report 2026-12-23dh collector 多行脱敏+裸凭据

审查 P1-4/P2-5/P2-6，两脚本同构：
- pending 跟踪缩进：敏感键下嵌套映射（credentials: /
  value: secret）整块脱敏；敏感键 { / [ 均进 pending。
- 未闭合引号敏感值续行脱敏（未转义引号奇偶判定，
  转义引号不误触发）。
- 敏感 XML 开标签同行带文本未闭合进 xml 状态。
- 裸 Basic、$krb5tgs/pa/asrep$、{SSHA/SHA/CRYPT/MD5}
  形态脱敏+残留校验；64hex 敏感上下文脱敏（sh）。
- ps1 capture 写盘前残留校验与 sh 对齐，命中替换
  COLLECT-ERROR 不入包。
手工样本验证嵌套/引号/XML/Basic/SSHA/krb 全脱敏。
make gcc 0 警告，selftest FAIL 0 SKIP 20（首跑引号
奇偶误触发 12 FAIL，改未转义计数后绿）。
