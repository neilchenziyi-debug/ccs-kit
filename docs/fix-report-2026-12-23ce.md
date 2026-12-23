# fix-report 2026-12-23ce chrony/timesyncd drop-in 识别

审查 P3-3：chrony 仅 sources.d/*.sources 配 pool 时
scan 恒 FAIL 不收敛。v2_timesync_configured 增扫
/etc/chrony/sources.d、conf.d 与 timesyncd.conf.d
（NTP=）。make gcc 0 警告。
