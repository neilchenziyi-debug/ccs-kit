# eg Mint/Debian/v2s review batch (2026-12-23)
Fixed: postfix permit_all relay FAIL + fix strips it; allow_network exempts listen/mynetworks only, relay/master still checked (test expectation flipped PASS->MANUAL); PAM empty-password lock only when nullok work exists; bluetooth required alias bluez; Debian apt source append only ID=debian + known codename (bullseye/bookworm/trixie), derivatives/sid no longer get bogus suites; GDM TimedLogin honors allow_autologin_user scenario/EV.
Gates: make gcc 0 warnings; serial selftest FAIL 0 / SKIP 20.
Residual: LightDM later-dropin exempt comment, XDMCP later dropin, mintupdate visible keys, Mint source eligibility, Xfce/KDE user override, duplicate_ids, INI speed.
