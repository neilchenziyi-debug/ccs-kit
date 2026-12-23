# fix-report 2026-12-23dt WMI 类键/IFEO partial/DC ctx

Server 审查 P1/P2：
2. WMI 消费者以 (class,name) 为键，绑定保留类名按
   二元组匹配（同名异类不冒充；__EventConsumer 通用
   基类不算身份）。
9. IFEO WOW/Silent/AppInit 采集失败计 partial skip
   reason，不再静默跳过。
10. user_rights/cis_rights fix 在 DC/未知时不采
    holder ctx（省整轮 PS）。
make gcc 0 警告，selftest FAIL 0 SKIP 20。
