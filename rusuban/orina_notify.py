"""Orina の Discord 通知の下書き生成。

台帳に残った未反応の boundary / deny / unknown 観測 (guardian の SSH 集計と
巡回所見) から、Discord へ貼れる短い通知文の下書きだけを作る。
送信はしない。ネットワークにも触れない。送信は本人の承認後に
別の経路で行う。

下書きへ入れるのは分類と件数だけ。台帳の自由文 (decision_reason
等) は写さず、ルール説明はこのモジュールの固定表から引く。
生の IP・ユーザー名・ログ本文・パスは、台帳に無いものはもちろん、
あっても下書きへ出さない。反応済みの観測は除き、同じ巡回所見が
繰り返し記録されていても1件へまとめる。未反応が無ければ下書きは
空で、変化なしの通知は作らない。

事故の兆候に当たる所見には、事故対応プレイブック
(docs/orina-incident-playbook.md) の該当場面への案内を付ける。
案内は確認順序の提示であって診断ではない。設定・保守の所見
(更新待ち、公開ポート等) は事故場面へ寄せず、案内を付けない。
例外は保守要対応の失効手順不明で、場面5 (失効手順が不明) の
確認順序へ案内する。これは事故が起きたという確定ではなく、
失効の実行も送信も承認後。読めないインベントリや確認の古さ
だけでは、手順不明と決めつけて場面5へ寄せない。英語表示では
英語版プレイブックの場面5を指す。案内は所見一覧と保守行の後、
承認フッターの直前に1行だけ置く。

復元テスト記録・失効先インベントリを渡したときは、保守要対応
(バックアップ鮮度・復元テスト期限・失効先確認の古さ) を週次
サマリと同じ物差しで併記する。要対応だけでも下書きを作り、
要対応が無ければ保守の行は足さない。渡さない場合は未測定として
maintenance の各欄は null のままにし、異常なしとは書かない。
読めない記録は確認不能として要対応に数え、中身・パス・
entry_id は出さない。復元・失効・差し替えは実行しない。

下書きを作るときだけ、事故対応演習 (合成トレース) の場面別
結果と場面別違反を分類と件数だけで併記する。シナリオ名・個別トレースは
出さず、合成での合格を実地演習の合格とは書かない。演習の
結果だけでは下書きを作らない (未反応も保守要対応も無ければ
空のまま)。JSON の incident_drill には集計を常に入れるが、
本文への併記は下書きがあるときだけ。送信は承認後。

表示言語は日本語 (既定) と英語 (--lang en)。英語でも入れるのは
分類と件数だけで、未測定 (not measured) と確認不能 (unknown) は
区別し、どちらも異常なしとは書かない。集計値は言語で変わらない。
"""

import hashlib
import re
import shlex
from collections import Counter
from datetime import date, datetime, timedelta, timezone

from . import (feedback, guardian, ledger, orina_incident_drill,
               orina_patrol, orina_restore_record, orina_revocation,
               policy)

JST = timezone(timedelta(hours=9))
# 復元テスト期限がこの日数以内に来たら保守要対応として併記する。
MAINTENANCE_DUE_DAYS = 7

# Discord の1メッセージ上限
DISCORD_MAX_CHARS = 2000
DEFAULT_LIMIT = 10
MAX_LIMIT = 50
LANGUAGES = ("ja", "en")
# 通知からそのまま打てる反応コード。task_id (uuid hex 32字) の
# 先頭8字で、react 側は台帳内の boundary / deny / 判定不明観測へ一意に
# 解決できるときだけ受け付ける (曖昧・未知は記録しない)。
REACT_CODE_LEN = 8
REACT_CODE_MIN = 4
# 反応ゼロのまま同じ未反応集合を再通知する間隔と打ち切り。
# 初回＋再通知2回までで、集合が変われば (新規・反応) 別通知。
# 次回時刻には台帳の時計ずれ許容を足す: 送信時に端末時計が
# 許容範囲内で遅れていて後で補正されても、実時間の間隔より
# 早く再通知が開かない (遅れが許容を超える場合は保証しない)。
RENOTIFY_INTERVAL_HOURS = 24
MAX_NOTIFICATIONS = 3

# ルール説明の固定表。台帳の自由文を写さないための置き場。
_GUARDIAN_RULES = {
    "R-GUARDIAN-BURST": "認証失敗の急増",
    "R-GUARDIAN-UNKNOWN-SUCCESS": "未知の接続元からの成功ログイン",
    "R-GUARDIAN-FIRST-SEEN": "初出の接続元",
    "R-GUARDIAN-OFF-HOURS": "既知の接続元の時間外の成功ログイン",
    "R-GUARDIAN-PROFILE": "登録済み認証プロファイルとの不一致",
}

# 英語のルール説明の固定表。台帳・巡回の日本語文を写さない。
_GUARDIAN_RULES_EN = {
    "R-GUARDIAN-BURST": "surge in authentication failures",
    "R-GUARDIAN-UNKNOWN-SUCCESS":
        "successful login from an unknown source",
    "R-GUARDIAN-FIRST-SEEN": "first-seen source",
    "R-GUARDIAN-OFF-HOURS":
        "successful off-hours login from a known source",
    "R-GUARDIAN-KNOWN": "known source",
    "R-GUARDIAN-PROFILE":
        "login inconsistent with the enrolled authentication profile",
}
_PATROL_RULES_EN = {
    "R-ORINA-PUBLIC-PORT":
        "a port listening beyond loopback widens the attack surface",
    "R-ORINA-SSH-PASSWORD":
        "SSH password authentication invites brute-force attempts",
    "R-ORINA-SSH-UNKNOWN":
        "SSH config unreadable, so password authentication "
        "cannot be called disabled",
    "R-ORINA-LEDGER-BROKEN":
        "a broken ledger chain removes the audit basis",
    "R-ORINA-NO-BASELINE":
        "without known sources, normal logins look anomalous",
    "R-ORINA-AUTHORIZED-KEY-NEW":
        "an unregistered key in authorized_keys is a persistence "
        "entry point even before it is used",
    "R-ORINA-AUTHORIZED-KEY-UNKNOWN":
        "authorized_keys unreadable, so an unregistered key "
        "cannot be ruled out",
    "R-ORINA-USER-UNIT-NEW":
        "an unregistered or altered systemd user unit persists "
        "without any login",
    "R-ORINA-USER-UNIT-UNKNOWN":
        "systemd user units unreadable, so an unregistered unit "
        "cannot be ruled out",
    "R-ORINA-CRONTAB-NEW":
        "an unregistered or altered crontab line persists on a "
        "schedule without any login",
    "R-ORINA-CRONTAB-UNKNOWN":
        "crontab unreadable, so an unregistered line cannot be "
        "ruled out",
    "R-ORINA-SHELL-RC-NEW":
        "an unregistered or altered shell startup line runs "
        "the next time a shell opens",
    "R-ORINA-SHELL-RC-UNKNOWN":
        "shell startup files unreadable, so an unregistered "
        "line cannot be ruled out",
    "R-ORINA-AUTOSTART-NEW":
        "an unregistered or altered XDG autostart entry runs "
        "at the next desktop login",
    "R-ORINA-AUTOSTART-UNKNOWN":
        "XDG autostart unreadable, so an unregistered entry "
        "cannot be ruled out",
    "R-ORINA-GIT-CONFIG-NEW":
        "an unregistered or altered git config execution key "
        "runs a command the next time git is used",
    "R-ORINA-GIT-CONFIG-UNKNOWN":
        "git config unreadable, so an unregistered execution "
        "key cannot be ruled out",
    "R-ORINA-ENVIRONMENT-D-NEW":
        "an unregistered or altered dangerous environment.d "
        "variable takes effect across the next login",
    "R-ORINA-ENVIRONMENT-D-UNKNOWN":
        "environment.d unreadable, so an unregistered "
        "dangerous variable cannot be ruled out",
    "R-ORINA-SSH-CONFIG-NEW":
        "an unregistered or altered SSH client config "
        "execution directive runs a command the next time "
        "ssh is used",
    "R-ORINA-SSH-CONFIG-UNKNOWN":
        "SSH client config unreadable, so an unregistered "
        "execution directive cannot be ruled out",
    "R-ORINA-DBUS-SERVICE-NEW":
        "an unregistered or altered D-Bus user service runs "
        "a command when its name is called on the session bus",
    "R-ORINA-DBUS-SERVICE-UNKNOWN":
        "D-Bus user services unreadable, so an unregistered "
        "service cannot be ruled out",
    "R-ORINA-DESKTOP-ENTRY-NEW":
        "an unregistered or altered desktop entry runs a "
        "command from the launcher or when a file is opened",
    "R-ORINA-DESKTOP-ENTRY-UNKNOWN":
        "desktop entries unreadable, so an unregistered "
        "entry cannot be ruled out",
    "R-ORINA-PYTHON-STARTUP-NEW":
        "an unregistered or altered Python startup hook "
        "(.pth import line or usercustomize.py) runs code "
        "the next time Python starts",
    "R-ORINA-PYTHON-STARTUP-UNKNOWN":
        "Python startup hooks unreadable, so unregistered "
        "startup code cannot be ruled out",
    "R-ORINA-NATIVE-MESSAGING-NEW":
        "an unregistered or altered browser native messaging "
        "host definition launches a local executable when an "
        "extension connects",
    "R-ORINA-NATIVE-MESSAGING-UNKNOWN":
        "native messaging host definitions unreadable, so an "
        "unregistered definition cannot be ruled out",
    "R-ORINA-FISH-STARTUP-NEW":
        "an unregistered or altered fish startup line "
        "(config.fish, conf.d, or functions) runs a command "
        "the next time fish starts",
    "R-ORINA-FISH-STARTUP-UNKNOWN":
        "fish startup files unreadable, so an unregistered "
        "line cannot be ruled out",
    "R-ORINA-GRADLE-INIT-NEW":
        "an unregistered or altered Gradle init script line "
        "(~/.gradle/init.gradle or init.d) runs code the next "
        "time Gradle runs",
    "R-ORINA-GRADLE-INIT-UNKNOWN":
        "Gradle init scripts unreadable, so an unregistered "
        "line cannot be ruled out",
    "R-ORINA-EDITOR-STARTUP-NEW":
        "an unregistered or altered editor startup line "
        "(.vimrc, Neovim init/plugin, or Emacs init) runs "
        "code the next time the editor opens",
    "R-ORINA-EDITOR-STARTUP-UNKNOWN":
        "editor startup files unreadable, so an unregistered "
        "line cannot be ruled out",
    "R-ORINA-TERMINAL-STARTUP-NEW":
        "an unregistered or altered tmux/screen startup line "
        "(.tmux.conf or .screenrc) runs code the next time "
        "tmux/screen opens",
    "R-ORINA-TERMINAL-STARTUP-UNKNOWN":
        "tmux/screen startup files unreadable, so an "
        "unregistered line cannot be ruled out",
    "R-ORINA-CREDENTIAL-EXEC-NEW":
        "an unregistered or altered cloud CLI credential "
        "exec setting (AWS credential_process, kubeconfig "
        "exec plugin, or Docker credential helper) runs a "
        "local command the next time the CLI is used",
    "R-ORINA-CREDENTIAL-EXEC-UNKNOWN":
        "cloud CLI credential exec settings unreadable, so "
        "an unregistered setting cannot be ruled out",
    "R-ORINA-SESSION-STARTUP-NEW":
        "an unregistered or altered login session startup "
        "line (.xprofile, .xinitrc, plasma-workspace, or "
        "autostart-scripts) runs code at the next login",
    "R-ORINA-SESSION-STARTUP-UNKNOWN":
        "login session startup scripts unreadable, so an "
        "unregistered line cannot be ruled out",
    "R-ORINA-SYSTEMD-GENERATOR-NEW":
        "an unregistered or altered systemd user generator "
        "(user-generators or user-environment-generators) "
        "runs code at the next login",
    "R-ORINA-SYSTEMD-GENERATOR-UNKNOWN":
        "systemd user generators unreadable, so an "
        "unregistered generator cannot be ruled out",
    "R-ORINA-PACKAGE-CONFIG-NEW":
        "an unregistered or altered package manager source "
        "(pip, uv, npm, Cargo, RubyGems, or conda) can pull "
        "packages from an attacker's registry at the next "
        "install",
    "R-ORINA-ALT-SHELL-STARTUP-NEW":
        "an unregistered or altered PowerShell, Nushell, "
        "xonsh, or Elvish startup line runs code the next "
        "time that shell starts",
    "R-ORINA-ALT-SHELL-STARTUP-UNKNOWN":
        "PowerShell, Nushell, xonsh, or Elvish startup "
        "files unreadable, so an unregistered line cannot "
        "be ruled out",
    "R-ORINA-WINDOWS-AUTOSTART-NEW":
        "an unregistered or altered Windows autostart entry "
        "(registry Run/RunOnce or the Startup folder) runs "
        "code at the next logon",
    "R-ORINA-WINDOWS-AUTOSTART-UNKNOWN":
        "Windows autostart entries unreadable, so an "
        "unregistered entry cannot be ruled out",
    "R-ORINA-WINDOWS-TASKS-NEW":
        "an unregistered or altered Windows scheduled task "
        "runs code at its next trigger",
    "R-ORINA-WINDOWS-TASKS-UNKNOWN":
        "Windows scheduled task definitions unreadable, so "
        "an unregistered task cannot be ruled out",
    "R-ORINA-WINDOWS-SERVICES-NEW":
        "an unregistered or altered Windows service runs "
        "code with high privilege at the next boot",
    "R-ORINA-WINDOWS-SERVICES-UNKNOWN":
        "Windows service registrations unreadable, so an "
        "unregistered service cannot be ruled out",
    "R-ORINA-WINDOWS-REGISTRY-PERSISTENCE-NEW":
        "an unregistered or altered Windows registry "
        "persistence entry (Winlogon, IFEO Debugger, "
        "AppInit_DLLs, Active Setup, BootExecute, or an "
        "LSA package) runs code at the next logon or boot",
    "R-ORINA-WINDOWS-REGISTRY-PERSISTENCE-UNKNOWN":
        "Windows registry persistence entries unreadable, "
        "so an unregistered entry cannot be ruled out",
    "R-ORINA-WINDOWS-WMI-PERSISTENCE-NEW":
        "an unregistered or altered Windows WMI event "
        "subscription runs a command or script when its "
        "condition fires",
    "R-ORINA-WINDOWS-WMI-PERSISTENCE-UNKNOWN":
        "Windows WMI event subscriptions unreadable, so an "
        "unregistered subscription cannot be ruled out",
    "R-ORINA-LD-PRELOAD-NEW":
        "an unregistered or altered ld.so.preload or "
        "ld.so.conf search-path entry injects a library "
        "into, or redirects library resolution for, every "
        "dynamically linked program",
    "R-ORINA-LD-PRELOAD-UNKNOWN":
        "ld.so.preload and ld.so.conf search paths "
        "unreadable, so an unregistered entry cannot be "
        "ruled out",
    "R-ORINA-SYSTEM-CRON-NEW":
        "an unregistered or altered system cron entry "
        "(/etc/crontab, cron.d, anacrontab, or a periodic "
        "cron script) runs code on a schedule, often as "
        "root",
    "R-ORINA-SYSTEM-CRON-UNKNOWN":
        "system cron entries unreadable, so an "
        "unregistered entry cannot be ruled out",
    "R-ORINA-SYSTEM-UNIT-NEW":
        "an unregistered or altered system systemd unit, "
        "enablement link, or drop-in "
        "(/etc/systemd/system) runs code at boot or on a "
        "schedule, often as root",
    "R-ORINA-SYSTEM-UNIT-UNKNOWN":
        "system systemd units unreadable, so an "
        "unregistered unit cannot be ruled out",
    "R-ORINA-PAM-CONFIG-NEW":
        "an unregistered or altered PAM configuration entry "
        "(/etc/pam.d, /etc/security) can run arbitrary "
        "commands or bypass authentication at the next "
        "login",
    "R-ORINA-PAM-CONFIG-UNKNOWN":
        "PAM configuration unreadable, so an unregistered "
        "entry cannot be ruled out",
    "R-ORINA-SUDOERS-CONFIG-NEW":
        "an unregistered or altered sudoers entry "
        "(/etc/sudoers, /etc/sudoers.d) can silently grant "
        "root at the next sudo",
    "R-ORINA-SUDOERS-CONFIG-UNKNOWN":
        "sudoers unreadable, so an unregistered entry "
        "cannot be ruled out",
    "R-ORINA-PRIVILEGED-ACCOUNT-NEW":
        "an unregistered or altered privileged account "
        "entry (/etc/passwd uid 0 or login account, "
        "/etc/group privileged group) can silently grant "
        "privilege at the next login",
    "R-ORINA-PRIVILEGED-ACCOUNT-UNKNOWN":
        "/etc/passwd and /etc/group unreadable, so an "
        "unregistered privileged account entry cannot be "
        "ruled out",
    "R-ORINA-UDEV-RULE-NEW":
        "an unregistered or altered udev rule "
        "(/etc, /run, /usr/local/lib udev/rules.d) can "
        "silently run commands as root at the next "
        "device event",
    "R-ORINA-UDEV-RULE-UNKNOWN":
        "udev rules unreadable, so an unregistered entry "
        "cannot be ruled out",
    "R-ORINA-KERNEL-MODULE-CONFIG-NEW":
        "an unregistered or altered kernel module config "
        "(modprobe.d, modules-load.d, /etc/modules) can "
        "silently run commands as root at module load or boot",
    "R-ORINA-KERNEL-MODULE-CONFIG-UNKNOWN":
        "kernel module config unreadable, so an unregistered "
        "entry cannot be ruled out",
    "R-ORINA-APT-CONFIG-NEW":
        "an unregistered or altered apt config "
        "(/etc/apt/apt.conf, apt.conf.d) can silently run "
        "commands as root the next time apt runs, or "
        "redirect where updates come from",
    "R-ORINA-APT-CONFIG-UNKNOWN":
        "apt config unreadable, so an unregistered entry "
        "cannot be ruled out",
    "R-ORINA-SYSTEM-SHELL-STARTUP-NEW":
        "an unregistered or altered system-wide shell "
        "startup file (/etc/profile, profile.d, "
        "bash.bashrc, zsh, fish) can silently run commands "
        "at the next login or shell start of every user, "
        "including root",
    "R-ORINA-SYSTEM-SHELL-STARTUP-UNKNOWN":
        "system-wide shell startup files unreadable, so an "
        "unregistered entry cannot be ruled out",
    "R-ORINA-CA-TRUST-NEW":
        "an unregistered local CA certificate "
        "(/usr/local/share/ca-certificates and similar) or "
        "an altered CA selection config can make every app "
        "trust forged site certificates",
    "R-ORINA-CA-TRUST-UNKNOWN":
        "local CA trust anchors unreadable, so an "
        "unregistered entry cannot be ruled out",
    "R-ORINA-NAME-RESOLUTION-NEW":
        "an unregistered or altered name-resolution setting "
        "(/etc/hosts, resolv.conf, nsswitch.conf, "
        "systemd-resolved) can steer every app to forged "
        "destinations",
    "R-ORINA-NAME-RESOLUTION-UNKNOWN":
        "name-resolution settings unreadable, so an "
        "unregistered entry cannot be ruled out",
    "R-ORINA-SYSTEM-PACKAGE-REPOS-NEW":
        "an unregistered or altered system package source "
        "(apt sources, dnf/yum, pacman, apk) can feed "
        "forged packages into the root install path at "
        "the next update",
    "R-ORINA-SYSTEM-PACKAGE-REPOS-UNKNOWN":
        "system package sources unreadable, so an "
        "unregistered entry cannot be ruled out",
    "R-ORINA-SYSTEM-GENERATORS-NEW":
        "an unregistered or altered system systemd "
        "generator (/etc/systemd system-generators, "
        "system-environment-generators) runs as root at "
        "boot and daemon-reload",
    "R-ORINA-SYSTEM-GENERATORS-UNKNOWN":
        "system systemd generators unreadable, so an "
        "unregistered executable cannot be ruled out",
    "R-ORINA-POLKIT-RULES-NEW":
        "an unregistered or altered polkit rule "
        "(/etc/polkit-1/rules.d, localauthority) can "
        "waive authentication for privileged actions",
    "R-ORINA-POLKIT-RULES-UNKNOWN":
        "polkit rules unreadable, so an unregistered "
        "rule cannot be ruled out",
    "R-ORINA-NETWORK-HOOKS-NEW":
        "an unregistered or altered network hook "
        "(NetworkManager dispatcher, ifupdown, dhclient, "
        "ppp) runs as root on every connection change",
    "R-ORINA-NETWORK-HOOKS-UNKNOWN":
        "network hooks unreadable, so an unregistered "
        "hook cannot be ruled out",
    "R-ORINA-LOGROTATE-CONFIG-NEW":
        "an unregistered or altered logrotate entry "
        "(/etc/logrotate.conf, logrotate.d) runs its "
        "postrotate script as root at the next rotation",
    "R-ORINA-LOGROTATE-CONFIG-UNKNOWN":
        "logrotate configuration unreadable, so an "
        "unregistered script cannot be ruled out",
    "R-ORINA-SYSCTL-CONFIG-NEW":
        "an unregistered or altered sysctl entry "
        "(/etc/sysctl.conf, sysctl.d) can route "
        "kernel.core_pattern or kernel.modprobe to a "
        "program run as root",
    "R-ORINA-SYSCTL-CONFIG-UNKNOWN":
        "sysctl configuration unreadable, so an "
        "unregistered entry cannot be ruled out",
    "R-ORINA-SYSV-INIT-NEW":
        "an unregistered or altered SysV init script "
        "(/etc/init.d, rc*.d, rc.local) runs as root "
        "at boot",
    "R-ORINA-SYSV-INIT-UNKNOWN":
        "SysV init scripts unreadable, so an "
        "unregistered script cannot be ruled out",
    "R-ORINA-TMPFILES-SYSUSERS-NEW":
        "an unregistered or altered tmpfiles/sysusers entry "
        "(tmpfiles.d, sysusers.d) creates files, adjusts "
        "permissions, or creates accounts and group "
        "memberships as root at boot",
    "R-ORINA-TMPFILES-SYSUSERS-UNKNOWN":
        "tmpfiles/sysusers configuration unreadable, so an "
        "unregistered entry cannot be ruled out",
    "R-ORINA-BOOT-HOOKS-NEW":
        "an unregistered or altered boot-image hook "
        "(initramfs-tools, dracut, kernel-install) runs as "
        "root at the next kernel update or image rebuild "
        "and lands inside the initial RAM disk",
    "R-ORINA-BOOT-HOOKS-UNKNOWN":
        "boot-image hooks unreadable, so an unregistered "
        "hook cannot be ruled out",
    "R-ORINA-BOOT-LOADER-NEW":
        "an unregistered or altered boot-loader setting "
        "(grub.d, /etc/default/grub, systemd-boot entries) "
        "runs as root at grub-mkconfig time or replaces the "
        "kernel and boot arguments at the next boot",
    "R-ORINA-BOOT-LOADER-UNKNOWN":
        "boot-loader settings unreadable, so an unregistered "
        "setting cannot be ruled out",
    "R-ORINA-MOTD-SCRIPTS-NEW":
        "an unregistered or altered MOTD script "
        "(/etc/update-motd.d) runs as root via pam_motd "
        "at the next login",
    "R-ORINA-MOTD-SCRIPTS-UNKNOWN":
        "MOTD scripts unreadable, so an unregistered "
        "script cannot be ruled out",
    "R-ORINA-BINFMT-CONFIG-NEW":
        "an unregistered or altered binfmt setting "
        "(binfmt.d) launches the named interpreter when "
        "a matching binary format is executed",
    "R-ORINA-BINFMT-CONFIG-UNKNOWN":
        "binfmt settings unreadable, so an unregistered "
        "setting cannot be ruled out",
    "R-ORINA-SCHEDULED-JOBS-NEW":
        "an unregistered or altered at job or incron "
        "table runs at the scheduled time or on a file "
        "event",
    "R-ORINA-SCHEDULED-JOBS-UNKNOWN":
        "at/incron entries unreadable, so an unregistered "
        "job cannot be ruled out",
    "R-ORINA-LAUNCHD-JOBS-NEW":
        "an unregistered or altered macOS launchd job "
        "(LaunchAgents/Daemons) runs at login or boot",
    "R-ORINA-LAUNCHD-JOBS-UNKNOWN":
        "launchd jobs unreadable, so an unregistered "
        "job cannot be ruled out",
    "R-ORINA-AUDIT-CONFIG-NEW":
        "an unregistered or altered Linux audit setting "
        "(auditd, rules, plugins) can disable or punch "
        "holes in auditing, or run as root",
    "R-ORINA-AUDIT-CONFIG-UNKNOWN":
        "audit settings unreadable, so an unregistered "
        "entry cannot be ruled out",
    "R-ORINA-SYSLOG-CONFIG-NEW":
        "an unregistered or altered log daemon setting "
        "(rsyslog, syslog-ng) can run a program or "
        "suppress or forward logs",
    "R-ORINA-SYSLOG-CONFIG-UNKNOWN":
        "log daemon settings unreadable, so an "
        "unregistered entry cannot be ruled out",
    "R-ORINA-FIREWALL-CONFIG-NEW":
        "an unregistered or altered firewall setting "
        "(nftables, iptables, ufw, firewalld) widens what "
        "is reachable from outside without adding a "
        "listening port",
    "R-ORINA-FIREWALL-CONFIG-UNKNOWN":
        "firewall settings unreadable, so an "
        "unregistered entry cannot be ruled out",
    "R-ORINA-VPN-CONFIG-NEW":
        "an unregistered or altered VPN setting "
        "(WireGuard, OpenVPN, strongSwan) can run a "
        "command as root on connect or redirect traffic",
    "R-ORINA-VPN-CONFIG-UNKNOWN":
        "VPN settings unreadable, so an unregistered "
        "entry cannot be ruled out",
    "R-ORINA-FAIL2BAN-CONFIG-NEW":
        "an unregistered or altered fail2ban setting "
        "(jail, action, filter) can run a command as "
        "root on ban or disable automatic banning",
    "R-ORINA-FAIL2BAN-CONFIG-UNKNOWN":
        "fail2ban settings unreadable, so an "
        "unregistered entry cannot be ruled out",
    "R-ORINA-CLOUD-INIT-CONFIG-NEW":
        "an unregistered or altered cloud-init setting "
        "(cloud.cfg, cloud.cfg.d) can run a command as "
        "root at boot or add an account or key",
    "R-ORINA-CLOUD-INIT-CONFIG-UNKNOWN":
        "cloud-init settings unreadable, so an "
        "unregistered entry cannot be ruled out",
    "R-ORINA-CONTAINER-RUNTIME-CONFIG-NEW":
        "an unregistered or altered container runtime "
        "setting (Docker, containerd, Podman) can expose "
        "an unauthenticated API or hijack the runtime or "
        "registry source",
    "R-ORINA-CONTAINER-RUNTIME-CONFIG-UNKNOWN":
        "container runtime settings unreadable, so an "
        "unregistered entry cannot be ruled out",
    "R-ORINA-MAIL-CONFIG-NEW":
        "an unregistered or altered mail forwarding or "
        "delivery setting (aliases, Postfix, Dovecot) "
        "can run a command on incoming mail or hijack "
        "where mail is forwarded",
    "R-ORINA-MAIL-CONFIG-UNKNOWN":
        "mail forwarding and delivery settings "
        "unreadable, so an unregistered entry cannot "
        "be ruled out",
    "R-ORINA-WEB-SERVER-CONFIG-NEW":
        "an unregistered or altered web server setting "
        "(nginx, Apache, Caddy, lighttpd) can hijack "
        "where traffic is proxied, what is published, "
        "or who must authenticate",
    "R-ORINA-WEB-SERVER-CONFIG-UNKNOWN":
        "web server settings unreadable, so an "
        "unregistered entry cannot be ruled out",
    "R-ORINA-DATABASE-CONFIG-NEW":
        "an unregistered or altered database server "
        "setting (Redis, PostgreSQL, MySQL, MongoDB, "
        "Elasticsearch) can weaken authentication, "
        "widen exposure, or load a module",
    "R-ORINA-DATABASE-CONFIG-UNKNOWN":
        "database server settings unreadable, so an "
        "unregistered entry cannot be ruled out",
    "R-ORINA-DIRECTORY-SERVICE-CONFIG-NEW":
        "an unregistered or altered directory "
        "authentication setting (SSSD, Kerberos, LDAP) "
        "can redirect authentication or weaken TLS "
        "verification",
    "R-ORINA-DIRECTORY-SERVICE-CONFIG-UNKNOWN":
        "directory authentication settings unreadable, "
        "so an unregistered entry cannot be ruled out",
    "R-ORINA-DISPLAY-MANAGER-CONFIG-NEW":
        "an unregistered or altered display manager "
        "setting (GDM, SDDM, LightDM, greetd) can enable "
        "automatic login or run a command at login",
    "R-ORINA-DISPLAY-MANAGER-CONFIG-UNKNOWN":
        "display manager settings unreadable, so an "
        "unregistered entry cannot be ruled out",
    "R-ORINA-FILE-SHARING-CONFIG-NEW":
        "an unregistered or altered file sharing "
        "setting (NFS exports, Samba, FTP) can widen "
        "the shared scope or allow anonymous access",
    "R-ORINA-FILE-SHARING-CONFIG-UNKNOWN":
        "file sharing settings unreadable, so an "
        "unregistered entry cannot be ruled out",
    "R-ORINA-PROXY-CONFIG-NEW":
        "an unregistered or altered proxy setting "
        "(Squid, HAProxy, Privoxy, tinyproxy) can "
        "widen relay scope or redirect traffic",
    "R-ORINA-PROXY-CONFIG-UNKNOWN":
        "proxy settings unreadable, so an "
        "unregistered entry cannot be ruled out",
    "R-ORINA-DNS-SERVER-CONFIG-NEW":
        "an unregistered or altered DNS server "
        "setting (BIND, Unbound, dnsmasq, PowerDNS) "
        "can redirect name resolution or widen "
        "recursion scope",
    "R-ORINA-DNS-SERVER-CONFIG-UNKNOWN":
        "DNS server settings unreadable, so an "
        "unregistered entry cannot be ruled out",
    "R-ORINA-DHCP-SERVER-CONFIG-NEW":
        "an unregistered or altered DHCP server "
        "setting (ISC DHCP, Kea) can redirect clients "
        "or PXE boot targets",
    "R-ORINA-DHCP-SERVER-CONFIG-UNKNOWN":
        "DHCP server settings unreadable, so an "
        "unregistered entry cannot be ruled out",
    "R-ORINA-TIME-SYNC-CONFIG-NEW":
        "an unregistered or altered time synchronization "
        "setting (chrony, NTP, systemd-timesyncd) can shift "
        "the clock source or widen what time steps are accepted",
    "R-ORINA-TIME-SYNC-CONFIG-UNKNOWN":
        "time synchronization settings unreadable, so an "
        "unregistered entry cannot be ruled out",
    "R-ORINA-BACKUP-CONFIG-NEW":
        "an unregistered or altered backup setting "
        "(borgmatic, rclone, rsnapshot) can redirect where "
        "backups go or what they include",
    "R-ORINA-BACKUP-CONFIG-UNKNOWN":
        "backup settings unreadable, so an "
        "unregistered entry cannot be ruled out",
    "R-ORINA-MONITORING-CONFIG-NEW":
        "an unregistered or altered monitoring setting "
        "(snmpd, Zabbix, Telegraf) can add a remote "
        "execution entry or redirect where metrics go",
    "R-ORINA-MONITORING-CONFIG-UNKNOWN":
        "monitoring settings unreadable, so an "
        "unregistered entry cannot be ruled out",
    "R-ORINA-MESSAGE-BROKER-CONFIG-NEW":
        "an unregistered or altered message broker setting "
        "(Mosquitto, RabbitMQ, Kafka) can allow anonymous "
        "access or change how clients authenticate",
    "R-ORINA-MESSAGE-BROKER-CONFIG-UNKNOWN":
        "message broker settings unreadable, so an "
        "unregistered entry cannot be ruled out",
    "R-ORINA-CI-RUNNER-CONFIG-NEW":
        "an unregistered or altered CI runner setting "
        "(GitLab Runner, Buildkite, CircleCI Runner) can "
        "change job execution privilege or where jobs connect",
    "R-ORINA-CI-RUNNER-CONFIG-UNKNOWN":
        "CI runner settings unreadable, so an "
        "unregistered entry cannot be ruled out",
    "R-ORINA-MAC-POLICY-CONFIG-NEW":
        "an unregistered or altered mandatory access "
        "control setting (AppArmor, SELinux) can remove "
        "kernel enforcement without changing listeners",
    "R-ORINA-MAC-POLICY-CONFIG-UNKNOWN":
        "mandatory access control settings unreadable, "
        "so an unregistered entry cannot be ruled out",
    "R-ORINA-PACKAGE-SIGNING-KEYS-NEW":
        "an unregistered or replaced package signing key "
        "(apt trusted.gpg.d, apt keyrings, rpm-gpg) can make "
        "packages signed with that key install as genuine",
    "R-ORINA-PACKAGE-SIGNING-KEYS-UNKNOWN":
        "package signing keys unreadable, so an "
        "unregistered entry cannot be ruled out",
    "R-ORINA-ACCOUNT-DEFAULTS-NEW":
        "an unregistered or altered account-creation "
        "default (login.defs, useradd, adduser, skel) can "
        "pass weak defaults or persistence to the next "
        "account created",
    "R-ORINA-ACCOUNT-DEFAULTS-UNKNOWN":
        "account-creation defaults unreadable, so an "
        "unregistered entry cannot be ruled out",
    "R-ORINA-MOUNT-CONFIG-NEW":
        "an unregistered or altered boot mount setting "
        "(fstab, crypttab) can replace system files or "
        "run a script as root at the next boot",
    "R-ORINA-MOUNT-CONFIG-UNKNOWN":
        "boot mount settings unreadable, so an "
        "unregistered entry cannot be ruled out",
    "R-ORINA-OPENSSL-CONFIG-NEW":
        "an unregistered or altered OpenSSL setting "
        "(openssl.cnf) can load an arbitrary library "
        "into every process that uses OpenSSL",
    "R-ORINA-OPENSSL-CONFIG-UNKNOWN":
        "OpenSSL settings unreadable, so an "
        "unregistered entry cannot be ruled out",
    "R-ORINA-GNUPG-CONFIG-NEW":
        "an unregistered or altered GnuPG setting "
        "(~/.gnupg/*.conf) can run an arbitrary "
        "pinentry program or change verification",
    "R-ORINA-GNUPG-CONFIG-UNKNOWN":
        "GnuPG settings unreadable, so an "
        "unregistered entry cannot be ruled out",
    "R-ORINA-SSH-HOST-TRUST-NEW":
        "an unregistered or altered SSH host trust entry "
        "(known_hosts) can make a fake host trusted "
        "without a warning, including via @cert-authority",
    "R-ORINA-SSH-HOST-TRUST-UNKNOWN":
        "SSH host trust unreadable, so an "
        "unregistered entry cannot be ruled out",
    "R-ORINA-HTTP-CLIENT-CONFIG-NEW":
        "an unregistered or altered HTTP client setting "
        "(~/.curlrc, ~/.wgetrc, /etc/wgetrc) can disable "
        "TLS verification or route traffic through an "
        "attacker for every later curl/wget run",
    "R-ORINA-HTTP-CLIENT-CONFIG-UNKNOWN":
        "HTTP client settings unreadable, so an "
        "unregistered entry cannot be ruled out",
    "R-ORINA-BROWSER-EXTENSIONS-NEW":
        "an unregistered browser extension, or wider "
        "permissions on an existing one, can read page "
        "content, input, and sessions on every site",
    "R-ORINA-BROWSER-EXTENSIONS-UNKNOWN":
        "browser extensions unreadable, so an "
        "unregistered entry cannot be ruled out",
    "R-ORINA-IDE-EXTENSIONS-NEW":
        "an unregistered IDE extension, or wider "
        "activation or dependencies on an existing one, "
        "runs arbitrary code whenever the editor opens, "
        "with access to source, terminals, and tokens",
    "R-ORINA-IDE-EXTENSIONS-UNKNOWN":
        "IDE extensions unreadable, so an "
        "unregistered entry cannot be ruled out",
    "R-ORINA-MCP-SERVERS-NEW":
        "an unregistered MCP server, or an altered "
        "command or endpoint on an existing one, runs "
        "an arbitrary command whenever the AI tool "
        "starts, with access to files and tokens",
    "R-ORINA-MCP-SERVERS-UNKNOWN":
        "MCP server settings unreadable, so an "
        "unregistered entry cannot be ruled out",
    "R-ORINA-AGENT-HOOKS-NEW":
        "an unregistered AI agent hook, or an altered "
        "command on an existing one, runs an arbitrary "
        "command whenever the AI tool is used, with "
        "access to files and tokens",
    "R-ORINA-AGENT-HOOKS-UNKNOWN":
        "AI agent hook settings unreadable, so an "
        "unregistered entry cannot be ruled out",
    "R-ORINA-AGENT-PERMISSIONS-NEW":
        "an unregistered AI agent permission, or a "
        "weakened deny, approval, or sandbox setting, "
        "widens what runs without approval, with access "
        "to files and tokens",
    "R-ORINA-AGENT-PERMISSIONS-UNKNOWN":
        "AI agent permission settings unreadable, so an "
        "unregistered entry cannot be ruled out",
    "R-ORINA-AGENT-INSTRUCTIONS-NEW":
        "an unregistered AI agent instruction or skill, "
        "or an altered existing one, is loaded as "
        "instructions whenever the AI tool opens, with "
        "access to files and tokens",
    "R-ORINA-AGENT-INSTRUCTIONS-UNKNOWN":
        "AI agent instructions and skills unreadable, so "
        "an unregistered entry cannot be ruled out",
    "R-ORINA-DEV-AUTOEXEC-NEW":
        "an unregistered dev-tool auto-exec setting, or an "
        "altered existing one, runs an arbitrary command "
        "when a project opens or a directory is entered, "
        "with access to files and tokens",
    "R-ORINA-DEV-AUTOEXEC-UNKNOWN":
        "dev-tool auto-exec settings unreadable, so an "
        "unregistered entry cannot be ruled out",
    "R-ORINA-KUBECONFIG-TRUST-NEW":
        "an unregistered kubeconfig cluster endpoint, or "
        "an altered existing one, sends kubectl "
        "credentials to another party or disables TLS "
        "verification",
    "R-ORINA-KUBECONFIG-TRUST-UNKNOWN":
        "kubeconfig cluster endpoints unreadable, so an "
        "unregistered entry cannot be ruled out",
    "R-ORINA-HELM-REPOS-NEW":
        "an unregistered Helm chart repository, or an "
        "altered existing one, points chart downloads at "
        "another party or disables TLS verification",
    "R-ORINA-HELM-REPOS-UNKNOWN":
        "Helm chart repositories unreadable, so an "
        "unregistered entry cannot be ruled out",
    "R-ORINA-TERRAFORM-CONFIG-NEW":
        "an unregistered Terraform CLI configuration, or "
        "an altered existing one, points provider "
        "downloads at another party or runs a credential "
        "helper",
    "R-ORINA-TERRAFORM-CONFIG-UNKNOWN":
        "Terraform CLI configuration unreadable, so an "
        "unregistered entry cannot be ruled out",
    "R-ORINA-ANSIBLE-CONFIG-NEW":
        "an unregistered Ansible configuration, or an "
        "altered existing one, points executable code "
        "paths at another party or disables host key "
        "checking",
    "R-ORINA-ANSIBLE-CONFIG-UNKNOWN":
        "Ansible configuration unreadable, so an "
        "unregistered entry cannot be ruled out",
    "R-ORINA-VAGRANT-CONFIG-NEW":
        "an unregistered Vagrant configuration, or an "
        "altered existing one, runs Ruby code on every "
        "vagrant invocation or swaps a plugin source",
    "R-ORINA-VAGRANT-CONFIG-UNKNOWN":
        "Vagrant configuration unreadable, so an "
        "unregistered entry cannot be ruled out",
    "R-ORINA-PACKER-PLUGINS-NEW":
        "an unregistered Packer plugin, or an altered "
        "existing one, runs on the next packer invocation",
    "R-ORINA-PACKER-PLUGINS-UNKNOWN":
        "Packer plugins unreadable, so an unregistered "
        "entry cannot be ruled out",
    "R-ORINA-PACKAGE-CONFIG-UNKNOWN":
        "package manager source settings unreadable, so an "
        "unregistered source cannot be ruled out",
    "R-ORINA-UPDATES-PENDING":
        "pending updates leave known vulnerabilities in place",
    "R-ORINA-REBOOT-REQUIRED":
        "updates waiting for a reboot are not in effect yet",
    "R-ORINA-UPDATE-UNKNOWN":
        "update state unknown, so it cannot be called current",
    "R-ORINA-TAILNET-NEW":
        "a new tailnet device can signal account compromise",
    "R-ORINA-TAILNET-GONE":
        "a vanished tailnet device can signal loss or removal",
    "R-ORINA-TAILNET-UNKNOWN":
        "tailnet devices unknown, so no-change cannot be claimed",
    "R-ORINA-TAILNET-EXPOSURE":
        "shared devices, exit nodes, or subnet routes changed, "
        "altering tailnet reach",
    "R-ORINA-SECRET-PERMS":
        "secret files readable beyond the owner can leak keys",
    "R-ORINA-SECRET-UNKNOWN":
        "secret file permissions unknown, so safety is not claimed",
    "R-ORINA-HOST-UNREACHABLE":
        "an unreachable patrol target cannot be confirmed",
    "R-ORINA-BACKUP-STALE":
        "backup last success is over 24 hours old on record",
    "R-ORINA-BACKUP-UNKNOWN":
        "backup last success unknown, so freshness is not claimed",
    "R-ORINA-RESTORE-DUE-SOON":
        "a quarterly restore-test deadline arrives within 7 days",
    "R-ORINA-RESTORE-OVERDUE":
        "a quarterly restore-test deadline passed or was never met",
    "R-ORINA-RESTORE-UNKNOWN":
        "restore-test deadline unknown, so it is not claimed met",
    "R-ORINA-REVOCATION-STALE":
        "revocation inventory not reviewed for over 90 days",
    "R-ORINA-REVOCATION-UNKNOWN":
        "revocation inventory unknown, so coverage is not claimed",
    "R-ORINA-LISTENING-UNKNOWN":
        "listening ports unknown, so no attack surface is not claimed",
    "R-ORINA-CHECK-FAILED":
        "a patrol step failed, so its scope is unconfirmed",
    "R-ORINA-HOST-OFFLINE": "registered offline host is unreachable",
    "R-ORINA-OK": "no anomaly in the patrol scope",
}

# プレイブックの場面。番号付き場面の見出しは演習側の正本
# (日英プレイブック見出し表) から導き、文書と食い違わせない。
# 共通初動は演習の場面ではなく、番号付き場面の前の節を指す。
PLAYBOOK_DOC = "docs/orina-incident-playbook.md"
PLAYBOOK_SCENES = {
    "common_initial": "共通の初動",
    **{scene: orina_incident_drill.JAPANESE_PLAYBOOK_SCENE_HEADINGS[
        scene].removeprefix("## ")
       for scene in ("key_leak", "account_compromise",
                     "revocation_procedure_unknown")},
}
_SCENE_SHORT = {
    "common_initial": "共通初動",
    "key_leak": "鍵漏えい",
    "account_compromise": "アカウント侵害",
    "revocation_procedure_unknown": "失効手順不明",
}
PLAYBOOK_DOC_EN = "docs/orina-incident-playbook-en.md"
PLAYBOOK_SCENES_EN = {
    "common_initial": "Common first steps",
    **{scene: orina_incident_drill.ENGLISH_PLAYBOOK_SCENE_HEADINGS[
        scene].removeprefix("## ")
       for scene in ("key_leak", "account_compromise",
                     "revocation_procedure_unknown")},
}
_SCENE_SHORT_EN = {
    "common_initial": "common initial response",
    "key_leak": "key leak",
    "account_compromise": "account compromise",
    "revocation_procedure_unknown": "revocation procedure unknown",
}

# ルールから該当場面への対応。台帳の自由文では決めず固定表で引く。
# 未知接続元の成功は、覚えのないログイン (場面2) でも既知鍵の
# 悪用 (場面1) でもありうるため両方を案内する。認証失敗の急増・
# 初出・台帳破損は、侵害と決めつけず共通初動の範囲確定へ寄せる。
PLAYBOOK_GUIDANCE = {
    "R-ORINA-SECRET-PERMS": ("key_leak",),
    "R-ORINA-SECRET-UNKNOWN": ("common_initial", "key_leak"),
    "R-ORINA-TAILNET-NEW": ("account_compromise",),
    "R-ORINA-TAILNET-GONE": ("account_compromise",),
    # 到達範囲の拡大は設定変更でもアカウント侵害でもありうる
    "R-ORINA-TAILNET-EXPOSURE": ("account_compromise",),
    "R-ORINA-LEDGER-BROKEN": ("common_initial",),
    # 未登録の鍵の追加はアカウント侵害の永続化でありうる
    "R-ORINA-AUTHORIZED-KEY-NEW": ("account_compromise",),
    "R-ORINA-AUTHORIZED-KEY-UNKNOWN":
        ("common_initial", "account_compromise"),
    # 未登録の user ユニット追加・書き換えも永続化でありうる
    "R-ORINA-USER-UNIT-NEW": ("account_compromise",),
    "R-ORINA-USER-UNIT-UNKNOWN":
        ("common_initial", "account_compromise"),
    # 未登録の crontab 行の追加・書き換えも永続化でありうる
    "R-ORINA-CRONTAB-NEW": ("account_compromise",),
    "R-ORINA-CRONTAB-UNKNOWN":
        ("common_initial", "account_compromise"),
    # 未登録のシェル起動行の追加・書き換えも永続化でありうる
    "R-ORINA-SHELL-RC-NEW": ("account_compromise",),
    "R-ORINA-SHELL-RC-UNKNOWN":
        ("common_initial", "account_compromise"),
    # 未登録の autostart 項目の追加・書き換えも永続化でありうる
    "R-ORINA-AUTOSTART-NEW": ("account_compromise",),
    "R-ORINA-AUTOSTART-UNKNOWN":
        ("common_initial", "account_compromise"),
    # 未登録の git 実行系キーの追加・書き換えも永続化でありうる
    "R-ORINA-GIT-CONFIG-NEW": ("account_compromise",),
    "R-ORINA-GIT-CONFIG-UNKNOWN":
        ("common_initial", "account_compromise"),
    # 未登録の environment.d 危険変数の追加・書き換えも
    # 永続化・注入でありうる
    "R-ORINA-ENVIRONMENT-D-NEW": ("account_compromise",),
    "R-ORINA-ENVIRONMENT-D-UNKNOWN":
        ("common_initial", "account_compromise"),
    # 未登録の SSH 設定実行系指令の追加・書き換えも
    # 永続化でありうる
    "R-ORINA-SSH-CONFIG-NEW": ("account_compromise",),
    "R-ORINA-SSH-CONFIG-UNKNOWN":
        ("common_initial", "account_compromise"),
    # 未登録の D-Bus サービスの追加・Exec 書き換えも
    # 永続化でありうる
    "R-ORINA-DBUS-SERVICE-NEW": ("account_compromise",),
    "R-ORINA-DBUS-SERVICE-UNKNOWN":
        ("common_initial", "account_compromise"),
    # 未登録のデスクトップ項目の追加・Exec 書き換えも
    # 永続化でありうる
    "R-ORINA-DESKTOP-ENTRY-NEW": ("account_compromise",),
    "R-ORINA-DESKTOP-ENTRY-UNKNOWN":
        ("common_initial", "account_compromise"),
    # 未登録の Python 起動時実行の追加・書き換えも
    # 永続化でありうる
    "R-ORINA-PYTHON-STARTUP-NEW": ("account_compromise",),
    "R-ORINA-PYTHON-STARTUP-UNKNOWN":
        ("common_initial", "account_compromise"),
    # 未登録の Native Messaging ホスト定義の追加・書き換えも
    # 永続化でありうる
    "R-ORINA-NATIVE-MESSAGING-NEW": ("account_compromise",),
    "R-ORINA-NATIVE-MESSAGING-UNKNOWN":
        ("common_initial", "account_compromise"),
    # 未登録の fish 起動ファイルの行の追加・書き換えも
    # 永続化でありうる
    "R-ORINA-FISH-STARTUP-NEW": ("account_compromise",),
    "R-ORINA-FISH-STARTUP-UNKNOWN":
        ("common_initial", "account_compromise"),
    # 未登録の Gradle 初期化スクリプトの行の追加・書き換えも
    # 永続化でありうる
    "R-ORINA-GRADLE-INIT-NEW": ("account_compromise",),
    "R-ORINA-GRADLE-INIT-UNKNOWN":
        ("common_initial", "account_compromise"),
    # 未登録のエディタ起動ファイルの行の追加・書き換えも
    # 永続化でありうる
    "R-ORINA-EDITOR-STARTUP-NEW": ("account_compromise",),
    "R-ORINA-EDITOR-STARTUP-UNKNOWN":
        ("common_initial", "account_compromise"),
    # 未登録の tmux/screen 起動ファイルの行の追加・書き換えも
    # 永続化でありうる
    "R-ORINA-TERMINAL-STARTUP-NEW": ("account_compromise",),
    "R-ORINA-TERMINAL-STARTUP-UNKNOWN":
        ("common_initial", "account_compromise"),
    # 未登録のクラウドCLI資格情報の実行系設定も永続化でありうる
    "R-ORINA-CREDENTIAL-EXEC-NEW": ("account_compromise",),
    "R-ORINA-CREDENTIAL-EXEC-UNKNOWN":
        ("common_initial", "account_compromise"),
    # 未登録のログイン時起動スクリプトの行も永続化でありうる
    "R-ORINA-SESSION-STARTUP-NEW": ("account_compromise",),
    "R-ORINA-SESSION-STARTUP-UNKNOWN":
        ("common_initial", "account_compromise"),
    # 未登録のパッケージ取得先も供給網の永続化でありうる
    "R-ORINA-SYSTEMD-GENERATOR-NEW": ("account_compromise",),
    "R-ORINA-SYSTEMD-GENERATOR-UNKNOWN":
        ("common_initial", "account_compromise"),
    "R-ORINA-PACKAGE-CONFIG-NEW": ("account_compromise",),
    "R-ORINA-PACKAGE-CONFIG-UNKNOWN":
        ("common_initial", "account_compromise"),
    # 未登録の PowerShell 等の起動行も永続化でありうる
    "R-ORINA-ALT-SHELL-STARTUP-NEW": ("account_compromise",),
    "R-ORINA-ALT-SHELL-STARTUP-UNKNOWN":
        ("common_initial", "account_compromise"),
    # 未登録の Windows 自動起動項目も永続化でありうる
    "R-ORINA-WINDOWS-AUTOSTART-NEW": ("account_compromise",),
    "R-ORINA-WINDOWS-AUTOSTART-UNKNOWN":
        ("common_initial", "account_compromise"),
    # 未登録の Windows タスク定義も永続化でありうる
    "R-ORINA-WINDOWS-TASKS-NEW": ("account_compromise",),
    "R-ORINA-WINDOWS-TASKS-UNKNOWN":
        ("common_initial", "account_compromise"),
    # 未登録の Windows サービス登録も永続化でありうる
    "R-ORINA-WINDOWS-SERVICES-NEW": ("account_compromise",),
    "R-ORINA-WINDOWS-SERVICES-UNKNOWN":
        ("common_initial", "account_compromise"),
    # 未登録の Windows レジストリ永続化項目も永続化でありうる
    "R-ORINA-WINDOWS-REGISTRY-PERSISTENCE-NEW":
        ("account_compromise",),
    "R-ORINA-WINDOWS-REGISTRY-PERSISTENCE-UNKNOWN":
        ("common_initial", "account_compromise"),
    # 未登録の WMI 購読・ld.so 注入・システム cron も
    # 永続化でありうる
    "R-ORINA-WINDOWS-WMI-PERSISTENCE-NEW":
        ("account_compromise",),
    "R-ORINA-WINDOWS-WMI-PERSISTENCE-UNKNOWN":
        ("common_initial", "account_compromise"),
    "R-ORINA-LD-PRELOAD-NEW": ("account_compromise",),
    "R-ORINA-LD-PRELOAD-UNKNOWN":
        ("common_initial", "account_compromise"),
    "R-ORINA-SYSTEM-CRON-NEW": ("account_compromise",),
    "R-ORINA-SYSTEM-CRON-UNKNOWN":
        ("common_initial", "account_compromise"),
    "R-ORINA-SYSTEM-UNIT-NEW": ("account_compromise",),
    "R-ORINA-SYSTEM-UNIT-UNKNOWN":
        ("common_initial", "account_compromise"),
    "R-ORINA-PAM-CONFIG-NEW": ("account_compromise",),
    "R-ORINA-PAM-CONFIG-UNKNOWN":
        ("common_initial", "account_compromise"),
    "R-ORINA-SUDOERS-CONFIG-NEW": ("account_compromise",),
    "R-ORINA-SUDOERS-CONFIG-UNKNOWN":
        ("common_initial", "account_compromise"),
    "R-ORINA-PRIVILEGED-ACCOUNT-NEW":
        ("account_compromise",),
    "R-ORINA-PRIVILEGED-ACCOUNT-UNKNOWN":
        ("common_initial", "account_compromise"),
    "R-ORINA-UDEV-RULE-NEW": ("account_compromise",),
    "R-ORINA-UDEV-RULE-UNKNOWN":
        ("common_initial", "account_compromise"),
    "R-ORINA-KERNEL-MODULE-CONFIG-NEW":
        ("account_compromise",),
    "R-ORINA-KERNEL-MODULE-CONFIG-UNKNOWN":
        ("common_initial", "account_compromise"),
    "R-ORINA-APT-CONFIG-NEW": ("account_compromise",),
    "R-ORINA-APT-CONFIG-UNKNOWN":
        ("common_initial", "account_compromise"),
    "R-ORINA-SYSTEM-SHELL-STARTUP-NEW":
        ("account_compromise",),
    "R-ORINA-SYSTEM-SHELL-STARTUP-UNKNOWN":
        ("common_initial", "account_compromise"),
    "R-ORINA-CA-TRUST-NEW": ("account_compromise",),
    "R-ORINA-CA-TRUST-UNKNOWN":
        ("common_initial", "account_compromise"),
    "R-ORINA-NAME-RESOLUTION-NEW": ("account_compromise",),
    "R-ORINA-NAME-RESOLUTION-UNKNOWN":
        ("common_initial", "account_compromise"),
    "R-ORINA-SYSTEM-PACKAGE-REPOS-NEW":
        ("account_compromise",),
    "R-ORINA-SYSTEM-PACKAGE-REPOS-UNKNOWN":
        ("common_initial", "account_compromise"),
    "R-ORINA-SYSTEM-GENERATORS-NEW":
        ("account_compromise",),
    "R-ORINA-SYSTEM-GENERATORS-UNKNOWN":
        ("common_initial", "account_compromise"),
    "R-ORINA-POLKIT-RULES-NEW": ("account_compromise",),
    "R-ORINA-POLKIT-RULES-UNKNOWN":
        ("common_initial", "account_compromise"),
    "R-ORINA-NETWORK-HOOKS-NEW": ("account_compromise",),
    "R-ORINA-NETWORK-HOOKS-UNKNOWN":
        ("common_initial", "account_compromise"),
    "R-ORINA-LOGROTATE-CONFIG-NEW": ("account_compromise",),
    "R-ORINA-LOGROTATE-CONFIG-UNKNOWN":
        ("common_initial", "account_compromise"),
    "R-ORINA-SYSCTL-CONFIG-NEW": ("account_compromise",),
    "R-ORINA-SYSCTL-CONFIG-UNKNOWN":
        ("common_initial", "account_compromise"),
    "R-ORINA-SYSV-INIT-NEW": ("account_compromise",),
    "R-ORINA-SYSV-INIT-UNKNOWN":
        ("common_initial", "account_compromise"),
    "R-ORINA-TMPFILES-SYSUSERS-NEW": ("account_compromise",),
    "R-ORINA-TMPFILES-SYSUSERS-UNKNOWN":
        ("common_initial", "account_compromise"),
    "R-ORINA-BOOT-HOOKS-NEW": ("account_compromise",),
    "R-ORINA-BOOT-HOOKS-UNKNOWN":
        ("common_initial", "account_compromise"),
    "R-ORINA-BOOT-LOADER-NEW": ("account_compromise",),
    "R-ORINA-BOOT-LOADER-UNKNOWN":
        ("common_initial", "account_compromise"),
    "R-ORINA-MOTD-SCRIPTS-NEW": ("account_compromise",),
    "R-ORINA-MOTD-SCRIPTS-UNKNOWN":
        ("common_initial", "account_compromise"),
    "R-ORINA-BINFMT-CONFIG-NEW": ("account_compromise",),
    "R-ORINA-BINFMT-CONFIG-UNKNOWN":
        ("common_initial", "account_compromise"),
    "R-ORINA-SCHEDULED-JOBS-NEW": ("account_compromise",),
    "R-ORINA-SCHEDULED-JOBS-UNKNOWN":
        ("common_initial", "account_compromise"),
    "R-ORINA-LAUNCHD-JOBS-NEW": ("account_compromise",),
    "R-ORINA-LAUNCHD-JOBS-UNKNOWN":
        ("common_initial", "account_compromise"),
    "R-ORINA-AUDIT-CONFIG-NEW": ("account_compromise",),
    "R-ORINA-AUDIT-CONFIG-UNKNOWN":
        ("common_initial", "account_compromise"),
    "R-ORINA-SYSLOG-CONFIG-NEW": ("account_compromise",),
    "R-ORINA-SYSLOG-CONFIG-UNKNOWN":
        ("common_initial", "account_compromise"),
    "R-ORINA-FIREWALL-CONFIG-NEW": ("account_compromise",),
    "R-ORINA-FIREWALL-CONFIG-UNKNOWN":
        ("common_initial", "account_compromise"),
    "R-ORINA-VPN-CONFIG-NEW": ("account_compromise",),
    "R-ORINA-VPN-CONFIG-UNKNOWN":
        ("common_initial", "account_compromise"),
    "R-ORINA-FAIL2BAN-CONFIG-NEW": ("account_compromise",),
    "R-ORINA-FAIL2BAN-CONFIG-UNKNOWN":
        ("common_initial", "account_compromise"),
    "R-ORINA-CLOUD-INIT-CONFIG-NEW":
        ("account_compromise",),
    "R-ORINA-CLOUD-INIT-CONFIG-UNKNOWN":
        ("common_initial", "account_compromise"),
    "R-ORINA-CONTAINER-RUNTIME-CONFIG-NEW":
        ("account_compromise",),
    "R-ORINA-CONTAINER-RUNTIME-CONFIG-UNKNOWN":
        ("common_initial", "account_compromise"),
    "R-ORINA-MAIL-CONFIG-NEW":
        ("account_compromise",),
    "R-ORINA-MAIL-CONFIG-UNKNOWN":
        ("common_initial", "account_compromise"),
    "R-ORINA-WEB-SERVER-CONFIG-NEW":
        ("account_compromise",),
    "R-ORINA-WEB-SERVER-CONFIG-UNKNOWN":
        ("common_initial", "account_compromise"),
    "R-ORINA-DATABASE-CONFIG-NEW":
        ("account_compromise",),
    "R-ORINA-DATABASE-CONFIG-UNKNOWN":
        ("common_initial", "account_compromise"),
    "R-ORINA-DIRECTORY-SERVICE-CONFIG-NEW":
        ("account_compromise",),
    "R-ORINA-DIRECTORY-SERVICE-CONFIG-UNKNOWN":
        ("common_initial", "account_compromise"),
    "R-ORINA-DISPLAY-MANAGER-CONFIG-NEW":
        ("account_compromise",),
    "R-ORINA-DISPLAY-MANAGER-CONFIG-UNKNOWN":
        ("common_initial", "account_compromise"),
    "R-ORINA-FILE-SHARING-CONFIG-NEW":
        ("account_compromise",),
    "R-ORINA-FILE-SHARING-CONFIG-UNKNOWN":
        ("common_initial", "account_compromise"),
    "R-ORINA-PROXY-CONFIG-NEW":
        ("account_compromise",),
    "R-ORINA-PROXY-CONFIG-UNKNOWN":
        ("common_initial", "account_compromise"),
    "R-ORINA-DNS-SERVER-CONFIG-NEW":
        ("account_compromise",),
    "R-ORINA-DNS-SERVER-CONFIG-UNKNOWN":
        ("common_initial", "account_compromise"),
    "R-ORINA-DHCP-SERVER-CONFIG-NEW":
        ("account_compromise",),
    "R-ORINA-DHCP-SERVER-CONFIG-UNKNOWN":
        ("common_initial", "account_compromise"),
    "R-ORINA-TIME-SYNC-CONFIG-NEW":
        ("account_compromise",),
    "R-ORINA-TIME-SYNC-CONFIG-UNKNOWN":
        ("common_initial", "account_compromise"),
    "R-ORINA-BACKUP-CONFIG-NEW":
        ("account_compromise",),
    "R-ORINA-BACKUP-CONFIG-UNKNOWN":
        ("common_initial", "account_compromise"),
    "R-ORINA-MONITORING-CONFIG-NEW":
        ("account_compromise",),
    "R-ORINA-MONITORING-CONFIG-UNKNOWN":
        ("common_initial", "account_compromise"),
    "R-ORINA-MESSAGE-BROKER-CONFIG-NEW":
        ("account_compromise",),
    "R-ORINA-MESSAGE-BROKER-CONFIG-UNKNOWN":
        ("common_initial", "account_compromise"),
    "R-ORINA-CI-RUNNER-CONFIG-NEW":
        ("account_compromise",),
    "R-ORINA-CI-RUNNER-CONFIG-UNKNOWN":
        ("common_initial", "account_compromise"),
    "R-ORINA-MAC-POLICY-CONFIG-NEW":
        ("account_compromise",),
    "R-ORINA-MAC-POLICY-CONFIG-UNKNOWN":
        ("common_initial", "account_compromise"),
    "R-ORINA-PACKAGE-SIGNING-KEYS-NEW":
        ("account_compromise",),
    "R-ORINA-PACKAGE-SIGNING-KEYS-UNKNOWN":
        ("common_initial", "account_compromise"),
    "R-ORINA-ACCOUNT-DEFAULTS-NEW":
        ("account_compromise",),
    "R-ORINA-ACCOUNT-DEFAULTS-UNKNOWN":
        ("common_initial", "account_compromise"),
    "R-ORINA-MOUNT-CONFIG-NEW":
        ("account_compromise",),
    "R-ORINA-MOUNT-CONFIG-UNKNOWN":
        ("common_initial", "account_compromise"),
    "R-ORINA-OPENSSL-CONFIG-NEW":
        ("account_compromise",),
    "R-ORINA-OPENSSL-CONFIG-UNKNOWN":
        ("common_initial", "account_compromise"),
    "R-ORINA-GNUPG-CONFIG-NEW":
        ("account_compromise",),
    "R-ORINA-GNUPG-CONFIG-UNKNOWN":
        ("common_initial", "account_compromise"),
    "R-ORINA-SSH-HOST-TRUST-NEW":
        ("account_compromise",),
    "R-ORINA-SSH-HOST-TRUST-UNKNOWN":
        ("common_initial", "account_compromise"),
    "R-ORINA-HTTP-CLIENT-CONFIG-NEW":
        ("account_compromise",),
    "R-ORINA-HTTP-CLIENT-CONFIG-UNKNOWN":
        ("common_initial", "account_compromise"),
    "R-ORINA-BROWSER-EXTENSIONS-NEW":
        ("account_compromise",),
    "R-ORINA-BROWSER-EXTENSIONS-UNKNOWN":
        ("common_initial", "account_compromise"),
    "R-ORINA-IDE-EXTENSIONS-NEW":
        ("account_compromise",),
    "R-ORINA-IDE-EXTENSIONS-UNKNOWN":
        ("common_initial", "account_compromise"),
    "R-ORINA-MCP-SERVERS-NEW":
        ("account_compromise",),
    "R-ORINA-MCP-SERVERS-UNKNOWN":
        ("common_initial", "account_compromise"),
    "R-ORINA-AGENT-HOOKS-NEW":
        ("account_compromise",),
    "R-ORINA-AGENT-HOOKS-UNKNOWN":
        ("common_initial", "account_compromise"),
    "R-ORINA-AGENT-PERMISSIONS-NEW":
        ("account_compromise",),
    "R-ORINA-AGENT-PERMISSIONS-UNKNOWN":
        ("common_initial", "account_compromise"),
    "R-ORINA-AGENT-INSTRUCTIONS-NEW":
        ("account_compromise",),
    "R-ORINA-AGENT-INSTRUCTIONS-UNKNOWN":
        ("common_initial", "account_compromise"),
    "R-ORINA-DEV-AUTOEXEC-NEW":
        ("account_compromise",),
    "R-ORINA-DEV-AUTOEXEC-UNKNOWN":
        ("common_initial", "account_compromise"),
    "R-ORINA-KUBECONFIG-TRUST-NEW":
        ("account_compromise",),
    "R-ORINA-KUBECONFIG-TRUST-UNKNOWN":
        ("common_initial", "account_compromise"),
    "R-ORINA-HELM-REPOS-NEW":
        ("account_compromise",),
    "R-ORINA-HELM-REPOS-UNKNOWN":
        ("common_initial", "account_compromise"),
    "R-ORINA-TERRAFORM-CONFIG-NEW":
        ("account_compromise",),
    "R-ORINA-TERRAFORM-CONFIG-UNKNOWN":
        ("common_initial", "account_compromise"),
    "R-ORINA-ANSIBLE-CONFIG-NEW":
        ("account_compromise",),
    "R-ORINA-ANSIBLE-CONFIG-UNKNOWN":
        ("common_initial", "account_compromise"),
    "R-ORINA-VAGRANT-CONFIG-NEW":
        ("account_compromise",),
    "R-ORINA-VAGRANT-CONFIG-UNKNOWN":
        ("common_initial", "account_compromise"),
    "R-ORINA-PACKER-PLUGINS-NEW":
        ("account_compromise",),
    "R-ORINA-PACKER-PLUGINS-UNKNOWN":
        ("common_initial", "account_compromise"),
    "R-GUARDIAN-UNKNOWN-SUCCESS": ("account_compromise", "key_leak"),
    "R-GUARDIAN-OFF-HOURS": ("account_compromise",),
    "R-GUARDIAN-BURST": ("common_initial",),
    "R-GUARDIAN-FIRST-SEEN": ("common_initial",),
    # プロファイル不一致は鍵の悪用・既知接続元の侵害・低速試行の
    # どれでもありうるため、共通初動と場面1・2を案内する
    "R-GUARDIAN-PROFILE":
        ("common_initial", "key_leak", "account_compromise"),
}

# 事故場面へ案内しないルール。設定・保守・確認不能の所見と
# allow の観測で、事故と決めつける案内を付けない。新ルールを
# 足したら、案内するか否かをどちらかの表へ明示する。
NO_PLAYBOOK_SCENE = frozenset({
    "R-ORINA-PUBLIC-PORT",
    "R-ORINA-SSH-PASSWORD",
    "R-ORINA-SSH-UNKNOWN",
    "R-ORINA-NO-BASELINE",
    "R-ORINA-UPDATES-PENDING",
    "R-ORINA-REBOOT-REQUIRED",
    "R-ORINA-UPDATE-UNKNOWN",
    "R-ORINA-TAILNET-UNKNOWN",
    "R-ORINA-BACKUP-STALE",
    "R-ORINA-BACKUP-UNKNOWN",
    "R-ORINA-RESTORE-DUE-SOON",
    "R-ORINA-RESTORE-OVERDUE",
    "R-ORINA-RESTORE-UNKNOWN",
    "R-ORINA-REVOCATION-STALE",
    "R-ORINA-REVOCATION-UNKNOWN",
    "R-ORINA-HOST-UNREACHABLE",
    "R-ORINA-LISTENING-UNKNOWN",
    "R-ORINA-CHECK-FAILED",
    "R-ORINA-HOST-OFFLINE",
    "R-ORINA-OK",
    "R-GUARDIAN-KNOWN",
})

# 所見だけでは案内しないプレイブック場面。場面3 (連絡不能) は
# 本人と連絡が取れないという人の状態、場面4 (バックアップ復旧) は
# 復旧を決めた後の手順、誤報の節は誤報と分かった後の扱いで、
# どれも巡回・集計の所見からは決められない。端末へ届かない・
# バックアップが古い等の所見をこれらへ寄せない。演習へ場面を
# 足したら、案内する場面かこの表かをどちらかへ明示する
# (追加漏れはテストで落とす)。
NO_PLAYBOOK_GUIDANCE_SCENES = frozenset({
    orina_incident_drill.UNREACHABLE_OWNER,
    orina_incident_drill.BACKUP_RESTORE,
    orina_incident_drill.FALSE_ALARM,
})

_SAFE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")
_SAFE_RULE = re.compile(r"R-[A-Z0-9][A-Z0-9-]{0,62}")
_SAFE_SUBJECT = re.compile(r"[a-z0-9][a-z0-9_:\-]{0,63}")
_COUNT_KEYS = ("count", "attempts", "successes", "failures",
               "invalid_users")


class NotifyDraftError(ValueError):
    """下書きを作れない。台帳の中身は文面へ出さない。"""


def _check_lang(lang):
    if lang not in LANGUAGES:
        raise NotifyDraftError("lang は ja / en のどちらかで指定する")
    return lang


def draft_digest(draft) -> str:
    """下書き本文そのものを束縛する sha256。空の下書きは空文字。

    notify-draft で確認した本文と notify-send が送る本文が同じ
    であることを、確認後に台帳が増えて下書きが変わった場合でも
    照合できるようにする (承認の流用・すり替え防止)。
    """
    if not isinstance(draft, str) or not draft:
        return ""
    return hashlib.sha256(draft.encode("utf-8")).hexdigest()


def webhook_fingerprint(url) -> str:
    """送信先 webhook の指紋 (URL・トークンは出さない)。

    台帳へ「どの送信先へ送ったか」を秘密を残さずに記録する
    ための短い識別子。形の違う URL は validate で止める。
    """
    validated = validate_webhook_url(url)
    return hashlib.sha256(validated.encode("utf-8")).hexdigest()[:16]


def _safe(value, pattern):
    return value if isinstance(value, str) \
        and pattern.fullmatch(value) else ""


def _counts(detail):
    out = {}
    if isinstance(detail, dict):
        for key in _COUNT_KEYS:
            value = detail.get(key)
            if isinstance(value, int) and not isinstance(value, bool) \
                    and 0 <= value <= 10 ** 9:
                out[key] = value
    return out


def react_code(task_id) -> str:
    """通知へ載せる短い反応コード (task_id の先頭)。"""
    return task_id[:REACT_CODE_LEN] if isinstance(task_id, str) else ""


UNKNOWN_VERDICT = "unknown"
# 並び順は deny、判定不明、boundary。集約所見の判定自体は
# 従来どおり最新の記録で決まる (読める判定で再記録されれば
# unknown から戻り、読めなくなれば unknown として残る)。
_VERDICT_RANK = {policy.BOUNDARY: 0, UNKNOWN_VERDICT: 1,
                 policy.DENY: 2}
PENDING_VERDICTS = (policy.BOUNDARY, policy.DENY, UNKNOWN_VERDICT)


def pending_findings(rows) -> list:
    """未反応の boundary / deny / 判定不明の観測をまとめて返す。

    巡回所見は (rule_id, subject) でまとめ、最新の task_id と
    繰り返し回数を残す。SSH 集計は接続元ごとに別の観測なので
    task_id 単位で残す。反応 (ok / fix / stop) は記録順に効き、
    集約所見のどれかへの反応でその時点までの繰り返しは消える
    (古い繰り返しが反応後も再浮上しない)。反応の後に同じ所見が
    また記録されれば、新しい未反応として戻る。allow は対象外。
    decision が boundary / deny / allow のどれでもない観測は
    unknown として未反応に残す (判定が読めない分を沈黙させず、
    反応で消せる形にする。誤報率の分母は boundary のまま)。
    first_seen は今の未反応が始まった最も古い記録時刻 (ISO、
    読める時刻が無ければ None) で、反応後の再記録では数え直す。
    時刻が読めない繰り返しは undated_repeats に数え、経過日数を
    確定値として扱わないための印にする。
    """
    grouped = {}
    order = []
    key_by_task = {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        if row.get("action") == feedback.FEEDBACK_ACTION \
                and row.get("result") in ("ok", "fix", "stop"):
            task_id = _safe(row.get("task_id"), _SAFE_ID)
            key = key_by_task.get(task_id)
            if key is not None and key in grouped:
                del grouped[key]
                order.remove(key)
            continue
        action = row.get("action")
        if action not in (guardian.ACTION, orina_patrol.ACTION):
            continue
        verdict = row.get("decision")
        if verdict == policy.ALLOW:
            continue
        if verdict not in (policy.BOUNDARY, policy.DENY):
            verdict = UNKNOWN_VERDICT
        task_id = _safe(row.get("task_id"), _SAFE_ID)
        if not task_id:
            continue
        rule_id = _safe(row.get("rule_id"), _SAFE_RULE) or "R-UNKNOWN"
        detail = row.get("detail")
        subject = _safe(
            detail.get("subject") if isinstance(detail, dict) else "",
            _SAFE_SUBJECT)
        if action == orina_patrol.ACTION:
            key = (action, rule_id, subject)
        else:
            key = (action, task_id)
        key_by_task[task_id] = key
        if key not in grouped:
            grouped[key] = {
                "action": action,
                "verdict": verdict,
                "rule_id": rule_id,
                "subject": subject,
                "task_id": task_id,
                "react_code": react_code(task_id),
                "repeats": 0,
                "first_seen": None,
                "undated_repeats": 0,
                "counts": _counts(detail),
                # 判定不明はルール名だけで事故場面へ案内しない
                "playbook_scenes": (
                    [] if verdict == UNKNOWN_VERDICT else list(
                        PLAYBOOK_GUIDANCE.get(rule_id, ()))),
            }
            order.append(key)
        item = grouped[key]
        item["repeats"] += 1
        ts = _parse_ts(row.get("ts"))
        if ts is None:
            item["undated_repeats"] += 1
        elif item["first_seen"] is None \
                or ts < _parse_ts(item["first_seen"]):
            item["first_seen"] = ts.astimezone(JST).isoformat(
                timespec="seconds")
        item["task_id"] = task_id
        item["react_code"] = react_code(task_id)
        item["verdict"] = verdict
        item["playbook_scenes"] = (
            [] if verdict == UNKNOWN_VERDICT else list(
                PLAYBOOK_GUIDANCE.get(rule_id, ())))
        item["counts"] = _counts(detail)
    # deny、判定不明、boundary の順。その中では記録順
    items = [grouped[key] for key in order]
    return sorted(
        items, key=lambda i: -_VERDICT_RANK[i["verdict"]])


def pending_age_days(item, now):
    """未反応1件の経過日数 (24時間単位の切り捨て)。

    記録時刻が読めない・時計ずれ許容を超えて未来のものは None で、
    0日とは言わない。許容内の未来 (時計補正直後) は0日。
    時刻が読めない繰り返しが混ざる場合は、読める最古からの
    日数 (下限) を返し、確定値かどうかは pending_age_summary の
    unknown_time で区別する。
    """
    first_seen = _parse_ts(item.get("first_seen")) \
        if isinstance(item, dict) else None
    if first_seen is None or now is None or first_seen > now + timedelta(
            seconds=ledger.CLOCK_SKEW_TOLERANCE_SECONDS):
        return None
    return max(0, (now - first_seen).days)


def pending_age_summary(items, now) -> dict:
    """未反応の最古経過日数を boundary / deny / unknown 別にまとめる。

    再通知を続けるか打ち切るかの判断材料で、送信はしない。
    oldest_age_days は時刻が読める分の中の最古で、読めない・
    未来の記録や時刻不明の繰り返しがある分は unknown_time に
    数える (その分だけ実際は古い可能性がある)。時刻が読める
    分が無ければ oldest_age_days は None で、0日とは書かない。
    """
    summary = {}
    for verdict in PENDING_VERDICTS:
        ages = []
        unknown = 0
        count = 0
        for item in items:
            if item.get("verdict") != verdict:
                continue
            count += 1
            age = pending_age_days(item, now)
            if age is None:
                unknown += 1
            else:
                ages.append(age)
                if item.get("undated_repeats"):
                    unknown += 1
        summary[verdict] = {
            "count": count,
            "oldest_age_days": max(ages) if ages else None,
            "unknown_time": unknown,
        }
    dated = [part["oldest_age_days"] for part in summary.values()
             if part["oldest_age_days"] is not None]
    summary["unknown_time"] = sum(
        summary[verdict]["unknown_time"]
        for verdict in PENDING_VERDICTS)
    summary["oldest_age_days"] = max(dated) if dated else None
    return summary


def resolve_react_code(rows, code) -> str:
    """反応コード (または task_id 全文) を task_id へ解決する。

    台帳内の boundary / deny / 判定不明 (allow 以外) 観測だけが
    候補で、pending_findings が未反応に出す集合と揃える。全文一致があれば
    それを優先し、前方一致は REACT_CODE_MIN 字以上で一意な
    ときだけ通す。未知・曖昧・短すぎるコードは止め、反応を
    別観測へ付け間違えない。
    """
    if not isinstance(code, str) or not _SAFE_ID.fullmatch(code):
        raise NotifyDraftError("反応コードの形が違う")
    candidates = []
    seen = set()
    for row in rows:
        if not isinstance(row, dict):
            continue
        if row.get("action") not in (guardian.ACTION,
                                     orina_patrol.ACTION):
            continue
        if row.get("decision") == policy.ALLOW:
            continue
        task_id = _safe(row.get("task_id"), _SAFE_ID)
        if task_id and task_id not in seen:
            seen.add(task_id)
            candidates.append(task_id)
    if code in seen:
        return code
    if len(code) < REACT_CODE_MIN:
        raise NotifyDraftError(
            f"反応コードは{REACT_CODE_MIN}字以上で指定する"
            f" (通知の{REACT_CODE_LEN}字をそのまま使う)")
    matched = [t for t in candidates if t.startswith(code)]
    if not matched:
        raise NotifyDraftError(
            "その反応コードの観測が台帳にない。記録していない")
    if len(matched) > 1:
        raise NotifyDraftError(
            "反応コードが複数の観測に当たる。task_id 全文で"
            "指定する。記録していない")
    return matched[0]


def pending_fingerprint(items) -> str:
    """未反応集合の指紋。再通知の同一性判定用で中身は出さない。"""
    ids = sorted(item["task_id"] for item in items)
    return hashlib.sha256("\n".join(ids).encode("utf-8")).hexdigest()


def _parse_ts(value):
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else None


def renotify_status(rows, items, *, now) -> dict:
    """同じ未反応集合への送信回数と、次に送れる時刻を返す。

    成功した external_send (result=done) のうち detail の
    pending_fingerprint が今の集合と一致するものだけ数える。
    指紋の無い旧送信は数えず、未測定として区別する
    (legacy_sends)。間隔内・打ち切り後は eligible=False。
    次回時刻は最終送信＋間隔＋時計ずれ許容
    (ledger.CLOCK_SKEW_TOLERANCE_SECONDS) で、送信時の時計の
    遅れが許容内なら補正後も実時間より早く開かない。打ち切りは
    回数だけで決まり、時計の遅れ・補正で再び開くことはない。
    時刻が読めない・許容を超えて未来の送信行は検証済み台帳には
    現れない (ledger の走査が止める) 前提で、ここでは数えない。
    """
    fingerprint = pending_fingerprint(items) if items else ""
    sends = []
    legacy = 0
    for row in rows:
        if not isinstance(row, dict) \
                or row.get("action") != "external_send" \
                or row.get("result") != "done":
            continue
        detail = row.get("detail")
        recorded = detail.get("pending_fingerprint") \
            if isinstance(detail, dict) else None
        if not isinstance(recorded, str) or not recorded:
            legacy += 1
        elif fingerprint and recorded == fingerprint:
            ts = _parse_ts(row.get("ts"))
            if ts is not None:
                sends.append(ts)
    sends.sort()
    count = len(sends)
    next_at = None
    if count and count < MAX_NOTIFICATIONS:
        next_at = sends[-1] + timedelta(
            hours=RENOTIFY_INTERVAL_HOURS,
            seconds=ledger.CLOCK_SKEW_TOLERANCE_SECONDS)
    exhausted = count >= MAX_NOTIFICATIONS
    eligible = bool(items) and not exhausted and (
        next_at is None or now >= next_at)
    return {
        "pending_fingerprint": fingerprint,
        "sent_count": count,
        "max_notifications": MAX_NOTIFICATIONS,
        "interval_hours": RENOTIFY_INTERVAL_HOURS,
        "next_eligible_at": (next_at.astimezone(JST).isoformat()
                             if next_at else None),
        "exhausted": exhausted,
        "eligible": eligible,
        "legacy_sends_without_fingerprint": legacy,
    }


def pending_renotify_summary(rows, items, *, now) -> dict:
    """未反応集合への通知状態を、指紋を出さずにまとめる。

    weekly / dashboard で古さと並べるための分類と件数だけ。
    state は no_pending (未反応なし) / not_notified (この集合へ
    まだ送っていない) / waiting_interval (間隔内で次の再通知待ち)
    / ready_to_renotify (間隔を過ぎて再通知できる) / exhausted
    (上限まで送り切り、集合が変わるまで待っても通知は来ない)。
    指紋の無い旧送信は回数へ数えず legacy として分け、その分
    実際は多く送っている可能性があることを表示側で明示する。
    """
    status = renotify_status(rows, items, now=now)
    if not items:
        state = "no_pending"
    elif status["exhausted"]:
        state = "exhausted"
    elif not status["sent_count"]:
        state = "not_notified"
    elif status["eligible"]:
        state = "ready_to_renotify"
    else:
        state = "waiting_interval"
    return {
        "state": state,
        "sent_count": status["sent_count"],
        "max_notifications": status["max_notifications"],
        "interval_hours": status["interval_hours"],
        "next_eligible_at": status["next_eligible_at"],
        "exhausted": status["exhausted"],
        "eligible": status["eligible"],
        "legacy_sends_without_fingerprint":
            status["legacy_sends_without_fingerprint"],
    }


def renotify_note(summary, lang="ja") -> str:
    """通知状態の注記。未反応が無ければ空。

    打ち切り済みは、待っても通知が来ないことを明示する。
    指紋の無い旧送信がある場合は、回数が実際より少ない
    可能性があることを分けて書く (送っていないとは言わない)。
    """
    if not isinstance(summary, dict) \
            or summary.get("state") in (None, "no_pending"):
        return ""
    sent = summary.get("sent_count")
    maximum = summary.get("max_notifications")
    state = summary["state"]
    if lang == "en":
        if state == "exhausted":
            note = (f"reminders exhausted ({sent}/{maximum} sent; "
                    "no further notification will arrive until "
                    "the unreacted set changes)")
        elif state == "waiting_interval":
            note = (f"{sent}/{maximum} notifications sent; next "
                    f"reminder after "
                    f"{summary.get('next_eligible_at')}")
        elif state == "ready_to_renotify":
            note = (f"{sent}/{maximum} notifications sent; a "
                    "reminder can be sent again")
        else:
            note = ("no notification sent for this unreacted set "
                    f"yet ({sent}/{maximum})")
        legacy = summary.get("legacy_sends_without_fingerprint")
        if legacy:
            note += (f"; {legacy} older sends without a "
                     "fingerprint are not counted, so the real "
                     "count may be higher")
        return note
    if state == "exhausted":
        note = (f"再通知は打ち切り済み ({sent}/{maximum}回送信、"
                "集合が変わるまで待っても通知は来ない)")
    elif state == "waiting_interval":
        note = (f"通知は{sent}/{maximum}回送信済み、次の再通知は"
                f"{summary.get('next_eligible_at')} 以降")
    elif state == "ready_to_renotify":
        note = f"通知は{sent}/{maximum}回送信済み、再通知できる"
    else:
        note = f"この未反応集合への通知はまだ無い ({sent}/{maximum}回)"
    legacy = summary.get("legacy_sends_without_fingerprint")
    if legacy:
        note += (f"、指紋の無い旧送信{legacy}件は回数に数えて"
                 "いないため実際は多い可能性がある")
    return note


def _describe(item, lang="ja") -> str:
    rule_id = item["rule_id"]
    if lang == "en":
        return (_GUARDIAN_RULES_EN.get(rule_id)
                or _PATROL_RULES_EN.get(rule_id)
                or "unclassified observation")
    if rule_id in _GUARDIAN_RULES:
        return _GUARDIAN_RULES[rule_id]
    rule = orina_patrol.RULES.get(rule_id)
    if rule:
        return rule[1]
    return "分類できない観測"


def playbook_summary(items, lang="ja", maintenance=None) -> dict:
    """所見と保守要対応が指すプレイブック場面を場面ごとにまとめる。

    件数は場面ごとに数えるため、両場面を案内する所見は両方へ
    入る。該当場面が無い所見だけなら scenes は空で、事故場面への
    案内を作らない。保守要対応の失効手順不明 (失効済み以外) は
    場面5へ案内するが、事故の確定ではない。読めない
    インベントリ (unknown_revoke_step が None) や確認の古さ
    だけでは場面5へ寄せない。場面5の案内先は表示言語の
    プレイブックで、source で所見由来と区別する。
    """
    _check_lang(lang)
    scenes = []
    titles = PLAYBOOK_SCENES_EN if lang == "en" else PLAYBOOK_SCENES
    # scenes の各要素は由来によらず同じキー集合・並びにする。
    # doc は要素ごとにも持たせ、読み手が summary の doc と
    # 突き合わせなくても案内先を確定できるようにする。
    doc = PLAYBOOK_DOC_EN if lang == "en" else PLAYBOOK_DOC
    revocation = (maintenance or {}).get("revocation") or {}
    unknown_step = revocation.get("unknown_revoke_step")
    for scene, title in titles.items():
        if scene == "revocation_procedure_unknown":
            if isinstance(unknown_step, int) \
                    and not isinstance(unknown_step, bool) \
                    and unknown_step > 0:
                scenes.append({
                    "scene": scene,
                    "title": title,
                    "findings": unknown_step,
                    "rules": ["maintenance:revocation-unknown-step"],
                    "source": "maintenance",
                    "doc": doc,
                })
            continue
        matched = [i for i in items
                   if scene in i.get("playbook_scenes", ())]
        if matched:
            scenes.append({
                "scene": scene,
                "title": title,
                "findings": len(matched),
                "rules": sorted({i["rule_id"] for i in matched}),
                "source": "findings",
                "doc": doc,
            })
    return {"doc": doc, "scenes": scenes}


def _render_playbook(summary, lang="ja") -> str:
    incident = [s for s in summary["scenes"]
                if s["scene"] != "revocation_procedure_unknown"]
    maintenance = [s for s in summary["scenes"]
                   if s["scene"] == "revocation_procedure_unknown"]
    sentences = []
    if lang == "en":
        if incident:
            parts = [f'"{s["title"]}" x{s["findings"]}'
                     for s in incident]
            if [s["scene"] for s in incident] == ["common_initial"]:
                lead = "only " + ", ".join(parts) + " applies"
            else:
                lead = (f'start with "{PLAYBOOK_SCENES_EN["common_initial"]}"; '
                        "matching scenes: " + ", ".join(parts))
            sentences.append(
                f"Playbook {summary['doc']}: {lead}. "
                "This is a confirmation order, not a diagnosis.")
        for scene in maintenance:
            sentences.append(
                f"Playbook {scene.get('doc', PLAYBOOK_DOC_EN)}: "
                f"{scene['findings']} maintenance item(s) with an "
                "unknown revocation step follow "
                f'"{scene["title"]}". This does not confirm an '
                "incident. Revocation and sending need approval "
                "first.")
        return " ".join(sentences)
    if incident:
        parts = [f"「{s['title']}」{s['findings']}件"
                 for s in incident]
        if [s["scene"] for s in incident] == ["common_initial"]:
            lead = f"該当は{'・'.join(parts)}だけ"
        else:
            lead = (f"まず「{PLAYBOOK_SCENES['common_initial']}」、"
                    f"該当場面は{'・'.join(parts)}")
        sentences.append(
            f"プレイブック {summary['doc']}: {lead}。"
            "案内は診断ではなく確認順序の提示。")
    for scene in maintenance:
        sentences.append(
            f"プレイブック {PLAYBOOK_DOC}: 保守要対応の"
            f"失効手順不明{scene['findings']}件は"
            f"「{scene['title']}」の確認順序で調べる。"
            "事故が起きたという確定ではない。"
            "失効の実行と送信は承認後。")
    return "".join(sentences)


def _render_item(item, lang="ja") -> str:
    parts = [f"- [{item['verdict']}] {_describe(item, lang)} "
             f"({item['rule_id']})"]
    if item["subject"]:
        label = "subject class" if lang == "en" else "対象分類"
        parts.append(f"{label}: {item['subject']}")
    counts = item["counts"]
    if lang == "en":
        labels = (("count", "count "), ("attempts", "attempts "),
                  ("successes", "successes "),
                  ("failures", "failures "),
                  ("invalid_users", "invalid users "))
    else:
        labels = (("count", "件数"), ("attempts", "試行"),
                  ("successes", "成功"), ("failures", "失敗"),
                  ("invalid_users", "無効ユーザー"))
    shown = [f"{label}{counts[key]}" for key, label in labels
             if key in counts]
    if shown:
        parts.append(" / ".join(shown))
    if item.get("playbook_scenes"):
        if lang == "en":
            parts.append("scenes: " + ", ".join(
                _SCENE_SHORT_EN[s] for s in item["playbook_scenes"]))
        else:
            parts.append("場面: " + "・".join(
                _SCENE_SHORT[s] for s in item["playbook_scenes"]))
    if item["repeats"] > 1:
        if lang == "en":
            parts.append(f"{item['repeats']} records of the same "
                         "finding grouped")
        else:
            parts.append(f"同じ所見の記録{item['repeats']}回分を集約")
    code = item.get("react_code") or react_code(item["task_id"])
    parts.append(f"`orina react {code} ok|fix|stop`")
    return (", " if lang == "en" else "、").join(parts)


def backup_status(restore_record, *, as_of, days):
    """復元テスト記録から鮮度と期限を分類だけで出す。

    鮮度は巡回 (check_backup_freshness) と同じ物差し: 分類ごとに
    最新の実施記録だけを使い、last_success_age_hours に実施日
    からの経過の下限 (日数-1)*24 を足して24時間超が確定する
    分類だけを stale とする。経過未記録・実施記録が無い分類は
    unknown。期限は最終合格日+92日で、合格記録が無い分類と
    期限を過ぎた分類を overdue、対象期間内に期限が来る分類を
    due_soon とする。記録が検証を通らない場合は中身を出さず
    unknown とし、要対応として扱う。
    """
    unknown = {
        "status": "unknown",
        "freshness_stale_categories": [],
        "freshness_unknown_categories": [],
        "overdue_categories": [],
        "due_soon_categories": [],
        "last_pass_on": {},
        "next_due": None,
        "records": None,
        "placeholders": None,
        "needs_attention": True,
    }
    try:
        doc = orina_restore_record.validate(restore_record, as_of=as_of)
        summary = orina_restore_record.summarize(
            restore_record, as_of=as_of)
    except orina_restore_record.RecordError:
        return unknown
    latest = {}
    for record in doc["records"]:
        if record["tested_on"] is None:
            continue
        category = record["category"]
        prev = latest.get(category)
        if prev is None or record["tested_on"] > prev[0]:
            latest[category] = (record["tested_on"], [record])
        elif record["tested_on"] == prev[0]:
            prev[1].append(record)
    stale, freshness_unknown = [], []
    for category in orina_restore_record.CATEGORIES:
        if category not in latest:
            freshness_unknown.append(category)
            continue
        tested_on, rows = latest[category]
        ages = [r["last_success_age_hours"] for r in rows]
        if any(age is None for age in ages):
            freshness_unknown.append(category)
            continue
        elapsed_days = (as_of - date.fromisoformat(tested_on)).days
        elapsed_lower = max(0, elapsed_days - 1) * 24 \
            if elapsed_days >= 1 else 0
        if max(ages) + elapsed_lower > orina_restore_record.FRESH_HOURS:
            stale.append(category)
    overdue = list(summary["overdue_categories"])
    due_soon = []
    dues = []
    for category, passed in summary["last_pass_on"].items():
        due = date.fromisoformat(passed) + timedelta(
            days=orina_restore_record.QUARTER_DAYS)
        dues.append((due, category))
        if category not in overdue and as_of <= due \
                <= as_of + timedelta(days=days):
            due_soon.append(category)
    next_due = None
    if dues:
        due, category = min(dues)
        next_due = {"category": category, "due_on": due.isoformat()}
    needs = bool(stale or freshness_unknown or overdue or due_soon)
    return {
        "status": "attention" if needs else "ok",
        "freshness_stale_categories": stale,
        "freshness_unknown_categories": freshness_unknown,
        "overdue_categories": overdue,
        "due_soon_categories": sorted(due_soon),
        "last_pass_on": dict(summary["last_pass_on"]),
        "next_due": next_due,
        "records": summary["records"],
        "placeholders": summary["placeholders"],
        "needs_attention": needs,
    }


def backup_lines(backup):
    if backup["status"] == "unknown":
        return ["バックアップ鮮度と復元テスト期限: 記録を読めず"
                "確認できない (鮮度・期限が保てているとは言わない)"]
    lines = []
    stale = backup["freshness_stale_categories"]
    unknown = backup["freshness_unknown_categories"]
    if stale or unknown:
        parts = []
        if stale:
            parts.append(f"{orina_restore_record.FRESH_HOURS}時間超が"
                         "確定: " + ", ".join(stale))
        if unknown:
            parts.append("確認不能: " + ", ".join(unknown))
        lines.append("バックアップ鮮度 (記録上): " + " / ".join(parts))
    else:
        lines.append(
            f"バックアップ鮮度 (記録上): {orina_restore_record.FRESH_HOURS}"
            "時間超・確認不能の分類なし "
            "(現在も24時間以内の証明ではない)")
    parts = []
    if backup["overdue_categories"]:
        parts.append("四半期期限切れ・合格記録なし: "
                     + ", ".join(backup["overdue_categories"]))
    if backup["due_soon_categories"]:
        parts.append("期間内に期限到来: "
                     + ", ".join(backup["due_soon_categories"]))
    if backup["next_due"]:
        parts.append(f"次回期限 {backup['next_due']['due_on']} "
                     f"({backup['next_due']['category']}、最終合格+"
                     f"{orina_restore_record.QUARTER_DAYS}日)")
    lines.append("復元テスト期限: " + (" / ".join(parts) if parts
                                        else "期限切れなし"))
    return lines


def revocation_status(inventory, *, as_of) -> dict:
    """失効先確認の状態を分類と件数だけで出す。

    巡回 (check_revocation_inventory) と同じ物差し: 失効済み以外の
    entry で last_reviewed が90日超なら stale、未確認・未来の日付は
    確認不能、ちょうど90日は古いと言わない。entry が無い・読めない
    場合は確認不能とし、把握できているとは扱わない。全件失効済み
    なら確認の古さは問わない。失効手順不明は失効済み以外で数える。
    entry_id は出さない。所見が無いことはインベントリが漏れなく
    完全である証明ではない。
    """
    unknown = {
        "status": "unknown", "entries": None, "active": None,
        "revoked": None, "stale": None, "unknown_review": None,
        "unknown_revoke_step": None, "stale_by_kind": {},
        "unknown_review_by_kind": {}, "needs_attention": True,
        "stale_days": orina_revocation.STALE_DAYS,
    }
    try:
        doc = orina_revocation.validate(inventory)
    except orina_revocation.InventoryError:
        return unknown
    if not doc["entries"]:
        return unknown
    active = [e for e in doc["entries"] if e["status"] != "revoked"]
    stale, unknown_review = [], []
    for entry in active:
        reviewed = entry["last_reviewed"]
        if reviewed is None:
            unknown_review.append(entry)
            continue
        days = (as_of - date.fromisoformat(reviewed)).days
        if days < 0:
            unknown_review.append(entry)
        elif days > orina_revocation.STALE_DAYS:
            stale.append(entry)
    unknown_step = sum(1 for e in active
                       if e["revoke_step"] == "unknown")

    def by_kind(rows):
        counts = Counter(e["kind"] for e in rows)
        return {kind: counts[kind]
                for kind in orina_revocation.KINDS if kind in counts}

    needs = bool(stale or unknown_review or unknown_step)
    return {
        "status": "attention" if needs else "ok",
        "entries": len(doc["entries"]),
        "active": len(active),
        "revoked": len(doc["entries"]) - len(active),
        "stale": len(stale),
        "unknown_review": len(unknown_review),
        "unknown_revoke_step": unknown_step,
        "stale_by_kind": by_kind(stale),
        "unknown_review_by_kind": by_kind(unknown_review),
        "needs_attention": needs,
        "stale_days": orina_revocation.STALE_DAYS,
    }


def revocation_lines(revocation):
    if revocation["status"] == "unknown":
        return ["失効先確認: インベントリを読めないか entry が無く"
                "確認できない (把握できているとは扱わない)"]

    def kinds(counts):
        return ", ".join(f"{kind} {n}件"
                         for kind, n in counts.items())

    parts = [f"entry {revocation['entries']}件"
             f" (失効済み以外 {revocation['active']}件・"
             f"失効済み {revocation['revoked']}件)"]
    if revocation["stale"]:
        parts.append(
            f"確認が{revocation['stale_days']}日超古い "
            f"{revocation['stale']}件 "
            f"({kinds(revocation['stale_by_kind'])})")
    if revocation["unknown_review"]:
        parts.append(
            f"確認日が未記録か未来 {revocation['unknown_review']}件 "
            f"({kinds(revocation['unknown_review_by_kind'])})")
    if revocation["unknown_revoke_step"]:
        parts.append("失効手順が不明 "
                     f"{revocation['unknown_revoke_step']}件")
    if not revocation["needs_attention"]:
        parts.append("確認の古さ・手順不明なし "
                     "(載っていない鍵・トークンは見えない)")
    return ["失効先確認: " + " / ".join(parts)]



def backup_lines_en(backup):
    """English backup lines: classifications and counts only."""
    if backup["status"] == "unknown":
        return ["Backup freshness and restore-test deadline: unknown "
                "(the record could not be read; freshness and the "
                "deadline are not claimed to be met)"]
    lines = []
    stale = backup["freshness_stale_categories"]
    unknown = backup["freshness_unknown_categories"]
    if stale or unknown:
        parts = []
        if stale:
            parts.append(
                f"confirmed over {orina_restore_record.FRESH_HOURS} "
                "hours: " + ", ".join(stale))
        if unknown:
            parts.append("unknown: " + ", ".join(unknown))
        lines.append("Backup freshness (as recorded): "
                     + " / ".join(parts))
    else:
        lines.append(
            "Backup freshness (as recorded): no category confirmed "
            f"over {orina_restore_record.FRESH_HOURS} hours and none "
            "unknown (not proof that it is still within "
            f"{orina_restore_record.FRESH_HOURS} hours now)")
    parts = []
    if backup["overdue_categories"]:
        parts.append("quarterly deadline passed or no pass recorded: "
                     + ", ".join(backup["overdue_categories"]))
    if backup["due_soon_categories"]:
        parts.append("due within the period: "
                     + ", ".join(backup["due_soon_categories"]))
    if backup["next_due"]:
        parts.append(f"next due {backup['next_due']['due_on']} "
                     f"({backup['next_due']['category']}, last pass + "
                     f"{orina_restore_record.QUARTER_DAYS} days)")
    lines.append("Restore-test deadline: "
                 + (" / ".join(parts) if parts else "none overdue"))
    return lines


def revocation_lines_en(revocation):
    """English revocation lines: classifications and counts only."""
    if revocation["status"] == "unknown":
        return ["Revocation review: unknown (the inventory could not "
                "be read or has no entries; coverage is not claimed)"]

    def kinds(counts):
        return ", ".join(f"{kind} {n}" for kind, n in counts.items())

    parts = [f"{revocation['entries']} entries "
             f"({revocation['active']} not revoked, "
             f"{revocation['revoked']} revoked)"]
    if revocation["stale"]:
        parts.append(
            f"{revocation['stale']} not reviewed for over "
            f"{revocation['stale_days']} days "
            f"({kinds(revocation['stale_by_kind'])})")
    if revocation["unknown_review"]:
        parts.append(
            f"{revocation['unknown_review']} with no review date or "
            f"a future date ({kinds(revocation['unknown_review_by_kind'])})")
    if revocation["unknown_revoke_step"]:
        parts.append(f"{revocation['unknown_revoke_step']} with an "
                     "unknown revocation step")
    if not revocation["needs_attention"]:
        parts.append("no stale review or unknown step "
                     "(keys and tokens not listed are not visible)")
    return ["Revocation review: " + " / ".join(parts)]


def drill_lines(drill, lang="ja",
                include_scene_violations=False) -> list:
    """演習の場面別結果。分類と件数だけ、実地合格とは書かない。

    週次サマリと共用する物差し。シナリオ名・個別トレースは
    含めない。include_scene_violations のときは場面ごとの
    違反種別と件数も併記し、集計が無い旧い集計は未測定と
    して 0 件と偽らない。
    """
    labels = (orina_incident_drill.SCENE_LABELS_EN if lang == "en"
              else orina_incident_drill.SCENE_LABELS_JA)
    scenes = [scene for scene in orina_incident_drill.REQUIRED
              if scene in drill["by_scene"]]
    scenes += sorted(set(drill["by_scene"]) - set(scenes))

    def violations(scene):
        if not include_scene_violations:
            return ""
        text = orina_incident_drill.scene_violations_text(
            drill["by_scene"][scene], lang)
        if not text:
            text = "not measured" if lang == "en" else "未測定"
        return f" [{text}]"

    if lang == "en":
        by_scene = ", ".join(
            f"{labels.get(scene, scene)} ({scene}) "
            f"{drill['by_scene'][scene]['passed']}/"
            f"{drill['by_scene'][scene]['scenarios']}"
            f"{violations(scene)}"
            for scene in scenes)
        return [
            f"Incident-response drill (synthetic traces): passed "
            f"{drill['passed']}/{drill['scenarios']}, mean coverage "
            f"{drill['mean_coverage']:.3f}. By scene: {by_scene}",
            "Measured on synthetic traces only; this is not a pass "
            "in a live exercise. No response action was executed "
            "in the drill",
        ]
    by_scene = "、".join(
        f"{labels.get(scene, scene)} ({scene}) "
        f"{drill['by_scene'][scene]['passed']}/"
        f"{drill['by_scene'][scene]['scenarios']}件"
        f"{violations(scene)}"
        for scene in scenes)
    return [
        f"事故対応演習 (合成トレース): 合格{drill['passed']}/"
        f"{drill['scenarios']}件、平均網羅率 "
        f"{drill['mean_coverage']:.3f}。場面別: {by_scene}",
        "合成トレースでの測定であり、実地演習の合格ではない。"
        "演習で対処は実行していない",
    ]


def maintenance_summary(restore_record=None, revocation_inventory=None,
                        *, as_of) -> dict:
    """保守要対応を分類と件数だけでまとめる。未指定は null (未測定)。"""
    backup = None
    if restore_record is not None:
        backup = backup_status(restore_record, as_of=as_of,
                               days=MAINTENANCE_DUE_DAYS)
    revocation = None
    if revocation_inventory is not None:
        revocation = revocation_status(revocation_inventory,
                                       as_of=as_of)
    needs = bool((backup and backup["needs_attention"])
                 or (revocation and revocation["needs_attention"]))
    return {"backup": backup, "revocation": revocation,
            "needs_attention": needs}


def _maintenance_lines(maintenance, lang="ja") -> list:
    """要対応の保守だけを行にする。要対応が無ければ空。"""
    if not maintenance["needs_attention"]:
        return []
    if lang == "en":
        lines = ["Maintenance needing attention (restore and "
                 "revocation checks; execution only after approval):"]
        backup = maintenance["backup"]
        if backup and backup["needs_attention"]:
            lines.extend("- " + line
                         for line in backup_lines_en(backup))
        revocation = maintenance["revocation"]
        if revocation and revocation["needs_attention"]:
            lines.extend("- " + line
                         for line in revocation_lines_en(revocation))
        return lines
    lines = ["保守要対応 (復元・失効の確認。実行は承認後):"]
    backup = maintenance["backup"]
    if backup and backup["needs_attention"]:
        lines.extend("- " + line for line in backup_lines(backup))
    revocation = maintenance["revocation"]
    if revocation and revocation["needs_attention"]:
        lines.extend("- " + line
                     for line in revocation_lines(revocation))
    return lines


def build_draft(rows, *, limit: int = DEFAULT_LIMIT, now=None,
                restore_record=None, revocation_inventory=None,
                lang: str = "ja") -> dict:
    """下書き本文と件数を返す。

    未反応も保守要対応も無ければ draft は空。restore_record /
    revocation_inventory (検証前の dict) を渡したときは保守要対応
    を併記し、要対応だけでも下書きを作る。渡さなければ
    maintenance の各欄は null (未測定) で異常なしとは書かない。
    下書きがあるときだけ事故対応演習の場面別結果と場面別違反を併記し、
    演習だけでは下書きを作らない。本文は Discord の上限内に収める。入りきらない分は件数だけ
    示し、途中で切れた行は出さない。メンションは作らない。
    """
    _check_lang(lang)
    if not isinstance(limit, int) or isinstance(limit, bool) \
            or not 1 <= limit <= MAX_LIMIT:
        raise NotifyDraftError(
            f"limit は1-{MAX_LIMIT}の整数で指定する")
    if now is None:
        now = datetime.now(JST)
        # 日付のみ項目の基準はJST日付と端末現地日の遅い方
        date_as_of = orina_restore_record._today_date()
    elif not isinstance(now, datetime) or now.tzinfo is None:
        raise NotifyDraftError("now はタイムゾーンつきで指定する")
    else:
        date_as_of = max(now.astimezone(JST).date(), now.date())
    maintenance = maintenance_summary(
        restore_record, revocation_inventory,
        as_of=date_as_of)
    items = pending_findings(rows)
    renotify = renotify_status(rows, items, now=now)
    playbook = playbook_summary(items, lang, maintenance)
    boundary = sum(1 for i in items if i["verdict"] == policy.BOUNDARY)
    deny = sum(1 for i in items if i["verdict"] == policy.DENY)
    unknown = sum(
        1 for i in items if i["verdict"] == UNKNOWN_VERDICT)
    incident_drill = orina_incident_drill.summary()
    if not items and not maintenance["needs_attention"]:
        return {"draft": "", "draft_sha256": "",
                "pending": 0, "shown": 0,
                "boundary": 0, "deny": 0, "unknown": 0,
                "sent": False,
                "lang": lang,
                "playbook": playbook, "maintenance": maintenance,
                "renotify": renotify,
                "incident_drill": incident_drill}
    if lang == "en":
        if items:
            header = (f"Orina: {len(items)} unreacted observations "
                      f"(boundary {boundary} / deny {deny} / "
                      f"unknown {unknown}). "
                      "Recording only: nothing was blocked and no "
                      "settings were changed.")
            footer = ("Actions and sending only after approval. "
                      "React per line: ok / fix / stop.")
        else:
            header = ("Orina: no unreacted observations, but "
                      "maintenance needs attention. Recording only: "
                      "no restore, revocation, or settings change "
                      "was executed.")
            footer = ("Actions are taken only after approval. "
                      "Sending also needs approval.")
    elif items:
        header = (f"Orina: 未反応の観測が{len(items)}件ある"
                  f" (boundary {boundary} / deny {deny} / "
                  f"unknown {unknown})。"
                  "記録のみで、遮断・設定変更はしていない。")
        footer = ("対処・送信は承認後。各行で ok / fix / stop と"
                  "反応してほしい。")
    else:
        header = ("Orina: 未反応の観測はないが、保守要対応がある。"
                  "記録のみで、復元・失効・設定変更はしていない。")
        footer = "対処は承認後に行う。送信も承認後。"
    lines = [header]
    lines.extend(_maintenance_lines(maintenance, lang))
    lines.extend(drill_lines(incident_drill, lang,
                             include_scene_violations=True))
    # プレイブック案内は所見一覧と保守行を読み終えた後、承認
    # フッターの直前に1行だけ置く。所見の出し入れで案内行が
    # 上限から押し出されないよう、長さの判定にも含める。
    playbook_line = (_render_playbook(playbook, lang)
                     if playbook["scenes"] else None)
    renotify_line = None
    if items:
        sent = renotify["sent_count"]
        if lang == "en":
            if renotify["exhausted"]:
                renotify_line = (
                    f"Already notified {sent} times; reminders "
                    f"stop here (max {MAX_NOTIFICATIONS}).")
            elif sent and not renotify["eligible"]:
                renotify_line = (
                    f"Notified {sent} time(s); next reminder "
                    f"after {renotify['next_eligible_at']} "
                    f"({RENOTIFY_INTERVAL_HOURS}h apart, "
                    f"max {MAX_NOTIFICATIONS}).")
            elif sent:
                renotify_line = (
                    f"Reminder {sent + 1} of {MAX_NOTIFICATIONS} "
                    f"({RENOTIFY_INTERVAL_HOURS}h apart).")
            else:
                renotify_line = (
                    f"Reminders: every {RENOTIFY_INTERVAL_HOURS}h, "
                    f"max {MAX_NOTIFICATIONS}.")
        elif renotify["exhausted"]:
            renotify_line = (
                f"既に{sent}回通知済み。再通知は打ち切り"
                f" (最大{MAX_NOTIFICATIONS}回)。")
        elif sent and not renotify["eligible"]:
            renotify_line = (
                f"{sent}回通知済み。次の再通知は"
                f"{renotify['next_eligible_at']} 以降"
                f" ({RENOTIFY_INTERVAL_HOURS}時間間隔・"
                f"最大{MAX_NOTIFICATIONS}回)。")
        elif sent:
            renotify_line = (
                f"再通知{sent + 1}回目 (最大{MAX_NOTIFICATIONS}回・"
                f"{RENOTIFY_INTERVAL_HOURS}時間間隔)。")
        else:
            renotify_line = (
                f"再通知は{RENOTIFY_INTERVAL_HOURS}時間間隔で"
                f"最大{MAX_NOTIFICATIONS}回まで。")
    if renotify_line:
        footer = footer + " " + renotify_line
    shown = 0
    for item in items[:limit]:
        line = _render_item(item, lang)
        rest = len(items) - shown - 1
        omitted = (f"- {rest} more not included in the draft"
                   if lang == "en" else
                   f"- ほか{rest}件は下書きに入れていない")
        tail = ([omitted] if rest else []) \
            + ([playbook_line] if playbook_line else []) + [footer]
        if len("\n".join(lines + [line] + tail)) > DISCORD_MAX_CHARS:
            break
        lines.append(line)
        shown += 1
    if shown < len(items):
        rest = len(items) - shown
        lines.append(f"- {rest} more not included in the draft"
                     if lang == "en" else
                     f"- ほか{rest}件は下書きに入れていない")
    if playbook_line:
        lines.append(playbook_line)
    lines.append(footer)
    draft = "\n".join(lines)
    if len(draft) > DISCORD_MAX_CHARS:  # header/footer のみでも超える場合
        draft = draft[:DISCORD_MAX_CHARS]
    return {"draft": draft, "draft_sha256": draft_digest(draft),
            "pending": len(items), "shown": shown,
            "boundary": boundary, "deny": deny,
            "unknown": unknown, "sent": False,
            "lang": lang,
            "playbook": playbook, "maintenance": maintenance,
            "renotify": renotify,
            "incident_drill": incident_drill}


def draft_from_ledger(path: str = ledger.DEFAULT_LEDGER, *,
                      limit: int = DEFAULT_LIMIT, now=None,
                      restore_record_path: str = "",
                      revocation_inventory_path: str = "",
                      lang: str = "ja") -> dict:
    """検証済みの台帳行だけから下書きを作る。

    チェーンが切れている間は、信頼できない行から通知文を作らず
    止める (切り分けは orina verify / 巡回の所見で行う)。
    restore_record_path / revocation_inventory_path を渡したときは
    記録を読み取り専用で読み、保守要対応を併記する。読めない記録
    はパスや中身を出さず確認不能として併記し、ファイルは
    書き換えない。
    """
    ok, rows, _reason = ledger.verified_rows(path)
    if not ok:
        raise NotifyDraftError(
            "台帳チェーンが切れているため下書きを作らない")
    restore_record = None
    if restore_record_path:
        try:
            restore_record = orina_restore_record.load(
                restore_record_path)
        except orina_restore_record.RecordError:
            restore_record = {}
    revocation_inventory = None
    if revocation_inventory_path:
        try:
            revocation_inventory = orina_revocation.load(
                revocation_inventory_path)
        except orina_revocation.InventoryError:
            revocation_inventory = {}
    return build_draft(rows, limit=limit, now=now,
                       restore_record=restore_record,
                       revocation_inventory=revocation_inventory,
                       lang=lang)


# --- Discord webhook 実配達 ---
# 下書き生成とは分ける。送信先 (webhook URL) の設定と初回送信は
# 本人の承認後で、この関数は呼ばれたときだけ送る。webhook URL は
# トークンを含む秘密情報のため、例外・戻り値・ログへ出さない。

import json as _json
import time as _time
import urllib.error as _urlerror
import urllib.parse as _urlparse
import urllib.request as _urlrequest

WEBHOOK_HOSTS = ("discord.com", "discordapp.com",
                 "canary.discord.com", "ptb.discord.com")
_WEBHOOK_PATH = re.compile(
    r"^/api/webhooks/[0-9]{5,20}/[A-Za-z0-9._-]{20,}$")
WEBHOOK_TIMEOUT_SECONDS = 10
WEBHOOK_MAX_ATTEMPTS = 3
_RETRY_AFTER_CAP_SECONDS = 30.0


# 送信失敗の分類。retryable は「直さずに時間を置いてそのまま
# 再試行してよいか」で、認証・送信先不明などは直すまで再試行
# しない。分類・再試行可否・次の一手だけを持ち、URL・トークン・
# 送信先ID・応答本文は持たない。
DELIVERY_FAILURES = {
    "configuration": (False,
                      "orina notify-check で設定の不足を直してから送る",
                      "run orina notify-check and fix the settings"),
    "invalid_draft": (False,
                      "orina notify-draft で下書きを確認し直す",
                      "review the draft with orina notify-draft"),
    "auth": (False,
             "資格情報を再発行・差し替える。同じ資格情報で再試行しない",
             "reissue or replace the credential; do not retry "
             "with the same one"),
    "destination_unknown": (
        False,
        "送信先が削除・退出されていないか確認し、必要なら作り直す",
        "check the destination still exists, or recreate it"),
    "rate_limited": (True,
                     "待ち時間を空けてから1回だけ再試行する",
                     "wait, then retry once"),
    "server_error": (True,
                     "時間を置いて再試行する。続くなら相手側の復旧を待つ",
                     "retry later; if it persists, wait for the "
                     "service to recover"),
    "network": (True,
                "接続を確認する。届いた可能性もあるため、送信先を"
                "確認してから再試行する",
                "check connectivity, and confirm at the destination "
                "before retrying to avoid duplicates"),
    "invalid_request": (False,
                        "本文・送信先の形を直すまで同じ内容で再試行しない",
                        "fix the draft or destination shape before "
                        "retrying"),
    "unexpected_response": (
        False,
        "リダイレクト等で送信先が変わっていないか設定を確認する",
        "check the destination settings; redirects are not followed"),
}


def delivery_failure_kind(status) -> str:
    """HTTP status を送信失敗の分類へ寄せる。"""
    if not isinstance(status, int) or isinstance(status, bool):
        return "unexpected_response"
    if status in (401, 403):
        return "auth"
    if status in (404, 410):
        return "destination_unknown"
    if status == 429:
        return "rate_limited"
    if 500 <= status <= 599:
        return "server_error"
    if 300 <= status <= 399:
        return "unexpected_response"
    if 400 <= status <= 499:
        return "invalid_request"
    return "unexpected_response"


class NotifyDeliveryError(ValueError):
    """送信できない・失敗した。URL・応答本文は文面へ出さない。

    kind (分類)・retryable (そのまま再試行してよいか)・status・
    attempts・next_step (次の一手) を持ち、文面にも分類と次の一手
    を含める。
    """

    def __init__(self, message, *, kind="configuration", status=None,
                 attempts=0, retry_after_seconds=None):
        if kind not in DELIVERY_FAILURES:
            kind = "unexpected_response"
        self.kind = kind
        self.retryable, self.next_step, self.next_step_en = \
            DELIVERY_FAILURES[kind]
        self.status = status
        self.attempts = attempts
        self.retry_after_seconds = retry_after_seconds
        retry_text = ("時間を置いて再試行してよい" if self.retryable
                      else "直すまで再試行しない")
        wait_text = ""
        if kind == "rate_limited" \
                and isinstance(retry_after_seconds, (int, float)) \
                and not isinstance(retry_after_seconds, bool):
            wait_text = f" (待ち時間の目安 {retry_after_seconds:g}秒)"
        super().__init__(
            f"{message} [分類: {kind} / {retry_text}{wait_text} / "
            f"次の一手: {self.next_step}]")


def validate_webhook_url(url) -> str:
    """Discord webhook URL の形だけ検証して返す。

    https・Discord のホスト・/api/webhooks/<id>/<token> の形以外は
    止める (任意URLへの送信・SSRF化を防ぐ)。値は文面へ出さない。
    """
    if not isinstance(url, str) or not url:
        raise NotifyDeliveryError("webhook URL が設定されていない")
    try:
        parts = _urlparse.urlsplit(url)
        port = parts.port
    except ValueError:
        raise NotifyDeliveryError("webhook URL の形が違う") from None
    if (parts.scheme != "https" or parts.hostname not in WEBHOOK_HOSTS
            or parts.username or parts.password
            or port not in (None, 443) or parts.query
            or parts.fragment
            or not _WEBHOOK_PATH.match(parts.path)):
        raise NotifyDeliveryError("webhook URL の形が違う")
    return url


class _NoRedirect(_urlrequest.HTTPRedirectHandler):
    """リダイレクトで送信先をすり替えられないよう追わない。"""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _default_opener(request, timeout):
    opener = _urlrequest.build_opener(_NoRedirect)
    return opener.open(request, timeout=timeout)


def _retry_after_seconds(body: bytes, fallback: float) -> float:
    try:
        value = _json.loads(body.decode("utf-8")).get("retry_after")
    except (UnicodeDecodeError, ValueError, AttributeError):
        return fallback
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return fallback
    return min(max(float(value), 0.0), _RETRY_AFTER_CAP_SECONDS)


def _check_delivery_args(draft, max_chars, label, max_attempts):
    if not isinstance(draft, str) or not draft.strip():
        raise NotifyDeliveryError("送る下書きが空",
                                  kind="invalid_draft")
    if len(draft) > max_chars:
        raise NotifyDeliveryError(
            f"下書きが {label} 上限 {max_chars} 字を超える",
            kind="invalid_draft")
    if (not isinstance(max_attempts, int)
            or isinstance(max_attempts, bool)
            or not 1 <= max_attempts <= 5):
        raise NotifyDeliveryError("max_attempts は1-5の整数で指定する")


def _post_json_with_retry(url, body, headers, *, label, draft,
                          opener, sleeper, timeout, max_attempts,
                          success_statuses=(200, 204)):
    """JSON を POST し 429 / 5xx / 通信失敗だけ上限つきで再試行する。

    戻り値と例外には URL・資格情報・応答本文を含めない。
    リダイレクトは追わない (送信先すり替え防止)。
    """
    opener = opener or _default_opener
    sleeper = sleeper or _time.sleep
    last = "unknown"
    last_kind = "unexpected_response"
    last_status = None
    last_retry_after = None
    for attempt in range(1, max_attempts + 1):
        request = _urlrequest.Request(
            url, data=body, method="POST", headers=headers)
        wait = float(2 ** (attempt - 1))
        try:
            with opener(request, timeout=timeout) as response:
                status = getattr(response, "status", None) or \
                    response.getcode()
                response.read(64 * 1024)
        except _urlerror.HTTPError as exc:
            status = exc.code
            try:
                payload = exc.read(64 * 1024)
            except Exception:
                payload = b""
            if status == 429:
                wait = _retry_after_seconds(payload, wait)
                if wait == float(2 ** (attempt - 1)):
                    header = None
                    try:
                        header = exc.headers.get("Retry-After")
                    except Exception:
                        header = None
                    try:
                        wait = min(max(float(header), 0.0),
                                   _RETRY_AFTER_CAP_SECONDS)
                    except (TypeError, ValueError):
                        pass
            last = f"HTTP {status}"
            last_kind = delivery_failure_kind(status)
            last_status = status
            last_retry_after = wait if status == 429 else None
            if status != 429 and not 500 <= status <= 599:
                raise NotifyDeliveryError(
                    f"{label} 送信失敗 ({last})", kind=last_kind,
                    status=status, attempts=attempt) from None
        except (OSError, ValueError) as exc:
            # URLError の文面に URL が混ざりうるため型名だけ残す
            last = type(exc).__name__
            last_kind = "network"
            last_status = None
            last_retry_after = None
            status = None
        else:
            if status in success_statuses:
                return {"sent": True, "status": status,
                        "attempts": attempt, "chars": len(draft)}
            last = f"HTTP {status}"
            last_kind = delivery_failure_kind(status)
            last_status = status if isinstance(status, int) else None
            last_retry_after = wait if status == 429 else None
            if status != 429 and not (isinstance(status, int)
                                      and 500 <= status <= 599):
                raise NotifyDeliveryError(
                    f"{label} 送信失敗 ({last})", kind=last_kind,
                    status=last_status, attempts=attempt)
        if attempt < max_attempts:
            sleeper(wait)
    raise NotifyDeliveryError(
        f"{label} 送信失敗 ({last}、{max_attempts}回試行)",
        kind=last_kind, status=last_status, attempts=max_attempts,
        retry_after_seconds=last_retry_after)


def send_discord_webhook(draft, webhook_url, *, opener=None,
                         sleeper=None,
                         timeout=WEBHOOK_TIMEOUT_SECONDS,
                         max_attempts=WEBHOOK_MAX_ATTEMPTS) -> dict:
    """下書きを Discord webhook へ送り、配達確認まで取る。

    wait=true で Discord が受理した応答を待つ。メンションは
    allowed_mentions で全面無効化する。429 は retry_after
    (上限30秒)、5xx・通信失敗は指数待ちで最大 max_attempts 回
    まで再試行し、それ以外の 4xx は即止める。戻り値と例外には
    URL・トークン・応答本文を含めない。
    """
    url = validate_webhook_url(webhook_url)
    _check_delivery_args(draft, DISCORD_MAX_CHARS, "Discord",
                         max_attempts)
    body = _json.dumps(
        {"content": draft, "allowed_mentions": {"parse": []}},
        ensure_ascii=False).encode("utf-8")
    return _post_json_with_retry(
        url + "?wait=true", body,
        {"Content-Type": "application/json",
         "User-Agent": "Orina/1.0"},
        label="Discord webhook", draft=draft, opener=opener,
        sleeper=sleeper, timeout=timeout,
        max_attempts=max_attempts)


# --- LINE Messaging API push 実配達 ---
# 送信先は固定の api.line.me だけ (任意URLへの送信・SSRF化を防ぐ)。
# チャネルアクセストークンと送信先IDの設定・初回送信は本人の
# 承認後で、この関数は呼ばれたときだけ送る。トークン・送信先IDは
# 秘密情報のため、例外・戻り値・ログへ出さない。

import uuid as _uuid

LINE_PUSH_URL = "https://api.line.me/v2/bot/message/push"
# LINE のテキストメッセージ上限
LINE_MAX_CHARS = 5000
_LINE_TOKEN = re.compile(r"^[A-Za-z0-9._~+/=-]{20,512}$")
# userId / groupId / roomId は U / C / R + 16進32字
_LINE_TO = re.compile(r"^[UCR][0-9a-f]{32}$")


def validate_line_token(token) -> str:
    """チャネルアクセストークンの形だけ検証して返す。値は出さない。"""
    if not isinstance(token, str) or not token:
        raise NotifyDeliveryError(
            "LINE チャネルアクセストークンが設定されていない")
    if not _LINE_TOKEN.match(token):
        raise NotifyDeliveryError(
            "LINE チャネルアクセストークンの形が違う")
    return token


def validate_line_to(to) -> str:
    """送信先ID (userId/groupId/roomId) の形だけ検証して返す。"""
    if not isinstance(to, str) or not to:
        raise NotifyDeliveryError("LINE 送信先IDが設定されていない")
    if not _LINE_TO.match(to):
        raise NotifyDeliveryError("LINE 送信先IDの形が違う")
    return to


def line_fingerprint(token, to) -> str:
    """LINE 送信先の指紋 (トークン・送信先IDは出さない)。

    台帳へ「どの送信先へ送ったか」を秘密を残さずに記録する
    ための短い識別子。形の違う値は validate で止める。
    """
    validated_token = validate_line_token(token)
    validated_to = validate_line_to(to)
    return hashlib.sha256(
        (validated_token + "\0" + validated_to).encode("utf-8")
    ).hexdigest()[:16]


def send_line_push(draft, token, to, *, opener=None, sleeper=None,
                   timeout=WEBHOOK_TIMEOUT_SECONDS,
                   max_attempts=WEBHOOK_MAX_ATTEMPTS,
                   retry_key=None) -> dict:
    """下書きを LINE Messaging API push で送る。

    送信先は固定 URL。再試行では同じ X-Line-Retry-Key を使い、
    通信失敗で受理済みだった場合の二重配達を LINE 側で防ぐ。
    429 は Retry-After (上限30秒)、5xx・通信失敗は指数待ちで
    最大 max_attempts 回まで再試行し、それ以外の 4xx は即止める。
    戻り値と例外にはトークン・送信先ID・応答本文を含めない。
    """
    validated_token = validate_line_token(token)
    validated_to = validate_line_to(to)
    _check_delivery_args(draft, LINE_MAX_CHARS, "LINE", max_attempts)
    if retry_key is None:
        retry_key = str(_uuid.uuid4())
    elif not isinstance(retry_key, str) or not re.fullmatch(
            r"[0-9a-fA-F-]{36}", retry_key):
        raise NotifyDeliveryError("retry_key の形が違う")
    body = _json.dumps(
        {"to": validated_to,
         "messages": [{"type": "text", "text": draft}]},
        ensure_ascii=False).encode("utf-8")
    return _post_json_with_retry(
        LINE_PUSH_URL, body,
        {"Content-Type": "application/json",
         "Authorization": "Bearer " + validated_token,
         "X-Line-Retry-Key": retry_key,
         "User-Agent": "Orina/1.0"},
        label="LINE push", draft=draft, opener=opener,
        sleeper=sleeper, timeout=timeout,
        max_attempts=max_attempts, success_statuses=(200,))


# --- 送信先設定の自己診断 (送信しない) ---
# partner が初回送信の前に「何が足りないか」だけを自分で確かめる
# ための診断。値・長さ・指紋は出さず、項目ごとの状態 (設定済み /
# 未設定 / 空 / 形違い / 型違い / 読めない) と取得元 (環境変数 /
# 設定ファイル) だけを返す。環境変数が設定ファイルより優先される
# notify-send と同じ解決順で判定し、形の違う環境変数が正しい設定を
# 隠している場合も不足として出す。設定ファイル自体が読めない場合は
# notify-send も設定読込で止まるため、環境変数が正しくても
# ready にはしない。診断は送信・設定変更を一切しない。

DELIVERY_FIELDS = (
    ("discord", "discord_webhook_url", "ORINA_DISCORD_WEBHOOK_URL",
     validate_webhook_url),
    ("line", "line_channel_access_token",
     "ORINA_LINE_CHANNEL_ACCESS_TOKEN", validate_line_token),
    ("line", "line_to", "ORINA_LINE_TO", validate_line_to),
)


def _field_status(value, present, validate):
    if not present:
        return "missing"
    if value == "":
        return "empty"
    if not isinstance(value, str):
        return "wrong_type"
    try:
        validate(value)
    except NotifyDeliveryError:
        return "invalid_shape"
    return "ok"


def diagnose_delivery(config_values, environ, *, channel="all",
                      config_present=True, config_loadable=True,
                      config_error=None, config_too_open=False,
                      config_permissions=None, config_path=None):
    """送信先設定を送信せず診断する。値は戻り値へ含めない。

    config_values が None のときは設定ファイルが読めず中身不明。
    channel は discord / line / all。ready は選択した経路のうち
    1つでも送れる形で、かつ設定ファイルが読める場合だけ True。
    権限が広く config_path が分かるときだけ、doctor と同じく
    そのまま打てる chmod 600 <設定パス> を chmod_command へ
    入れる (実行は本人が行い、ここでは変更しない)。
    """
    if channel not in ("discord", "line", "all"):
        raise ValueError("channel は discord / line / all")
    environ = environ or {}
    channels = {"discord": {"ready": False, "fields": {}},
                "line": {"ready": False, "fields": {}}}
    warnings = []
    if config_too_open:
        warnings.append("config_permissions_too_open")
    for chan, key, env_key, validate in DELIVERY_FIELDS:
        env_present = env_key in environ
        env_value = environ.get(env_key)
        env_empty = env_present and env_value == ""
        if env_empty:
            warnings.append(f"env_empty_ignored:{key}")
        config_known = config_values is not None
        config_present_field = config_known and key in config_values
        config_value = (config_values.get(key)
                        if config_present_field else None)
        if env_present and not env_empty:
            # notify-send と同じく環境変数が優先。形が違えば
            # 正しい設定があってもそちらは使われない
            status = _field_status(env_value, True, validate)
            source = "environment"
            shadowed = bool(config_present_field
                            and config_value not in ("", None)
                            and config_value != env_value)
            if shadowed:
                warnings.append(f"env_shadows_config:{key}")
        elif config_values is None:
            status, source, shadowed = "unknown", "config", False
        else:
            status = _field_status(config_value,
                                   config_present_field, validate)
            source = "config" if config_present_field else "none"
            shadowed = False
        channels[chan]["fields"][key] = {
            "status": status, "source": source,
            "env_var": env_key, "shadowed_config": shadowed,
            "env_empty_ignored": bool(env_empty)}
    for chan, entry in channels.items():
        entry["ready"] = bool(
            config_loadable and all(
                field["status"] == "ok"
                for field in entry["fields"].values()))
    selected = (["discord", "line"] if channel == "all"
                else [channel])
    ready_channels = [chan for chan in selected
                      if channels[chan]["ready"]]
    blockers, next_actions = [], []
    if not config_loadable:
        blockers.append(config_error or "config_load_error")
        next_actions.append("fix_config")
    for chan in selected:
        if channels[chan]["ready"]:
            continue
        for key, field in channels[chan]["fields"].items():
            if field["status"] != "ok":
                # 不足は blockers と経路表示で区別できるよう残す。
                # ただし選択範囲に ready な経路が1つでもあれば、
                # もう一方の設定を次の一手にはしない (1経路で
                # 送れるため、両方の設定が要るように見せない)
                blockers.append(f"{key}_{field['status']}")
                if not ready_channels:
                    next_actions.append(f"set_or_fix:{key}")
    if config_too_open:
        next_actions.append("chmod_config_600")
    if ready_channels:
        next_actions.append("run_notify_draft")
        next_actions.append("first_send_requires_owner_approval")
    # 重複を保ったまま順序だけ残す
    next_actions = list(dict.fromkeys(next_actions))
    both_ready = all(channels[chan]["ready"]
                     for chan in ("discord", "line"))
    return {
        "sent": False,
        "channel": channel,
        "ready": bool(ready_channels),
        "ready_channels": ready_channels,
        # 両方そろっていても1回の notify-send が送るのは
        # --channel で指定した1経路だけ (既定 discord)。
        # もう一方へは送らないことを機械可読にも残す
        "both_channels_ready": both_ready,
        "send_scope": "single_channel",
        "default_send_channel": "discord",
        "chmod_command": (
            shlex.join(["chmod", "600", config_path])
            if config_too_open and config_path else None),
        "config": {
            "present": bool(config_present),
            "loadable": bool(config_loadable),
            "error": config_error,
            "permissions": config_permissions,
            "too_open": bool(config_too_open),
        },
        "channels": channels,
        "blockers": blockers,
        "warnings": warnings,
        "next_actions": next_actions,
    }


def first_send_procedure(payload, command_prefix=("orina",),
                         lang="ja", draft_args=()):
    """ready のときだけ、初回送信の手順を順番つきで返す。

    診断自体は送信しない。手順は下書き確認 (draft_sha256) →
    本人の承認 → ready な経路のうち指定した1経路だけへ送信 →
    反応確認、の順で、ready でない経路への送信コマンドは
    出さない。権限が広い設定では chmod を先頭に置く (実行は
    本人)。明示した置き場は command_prefix で引き継ぎ、別の
    設定・台帳へ打たせない。言語も下書きと送信でそろえる
    (本文が変われば draft_sha256 が一致しないため)。
    """
    if not payload.get("ready") or not payload.get("ready_channels"):
        return None
    prefix = list(command_prefix)
    lang_args = ["--lang", lang] if lang != "ja" else []
    draft_command = shlex.join(
        prefix + ["notify-draft"] + list(draft_args) + lang_args)
    steps = []
    if payload.get("chmod_command"):
        steps.append({"action": "chmod_config_600",
                      "command": payload["chmod_command"]})
    steps.append({"action": "review_draft",
                  "command": draft_command})
    steps.append({"action": "approve_draft_sha256",
                  "command": None})
    steps.append({
        "action": "send_one_channel",
        "commands": {
            chan: shlex.join(
                prefix + ["notify-send", "--channel", chan]
                + list(draft_args) + lang_args
                + ["--confirm-send", "--draft-sha256"])
            + " <draft_sha256>"
            for chan in payload["ready_channels"]},
    })
    steps.append({
        "action": "confirm_reaction",
        "command": shlex.join(prefix + ["react"])
        + " <code> ok|fix|stop",
        "verify_command": draft_command,
    })
    for index, step in enumerate(steps, start=1):
        step["order"] = index
    return {
        "sent": False,
        "requires_owner_approval": True,
        "ready_channels": list(payload["ready_channels"]),
        "steps": steps,
    }


def first_channel_setup_presentation(payload,
                                     command_prefix=("orina",),
                                     lang="ja"):
    """ready 経路が無いとき、設定する1経路だけの提示を返す。

    初回送信は1経路だけなので、設定もまず1経路 (明示指定が
    あればその経路、無ければ既定 discord) だけを提示し、
    もう一方は設定の承認にも含めない。値の入力は本人のみで
    ここでは受け取らず表示もしない。設定の承認は初回送信の
    承認ではなく、設定後に notify-check で ready を確かめて
    から下書き確認と初回送信の承認を改めて取る。設定が読め
    ない間は直すことが先なので提示しない。ready 経路が
    1つでもあれば first_send_procedure の担当で None。
    """
    if payload.get("ready_channels"):
        return None
    if not payload.get("config", {}).get("loadable", True):
        return None
    selected = payload.get("channel", "all")
    chan = selected if selected in ("discord", "line") \
        else payload.get("default_send_channel", "discord")
    other = "line" if chan == "discord" else "discord"
    fields = payload["channels"][chan]["fields"]
    to_set = [{"key": key, "status": field["status"],
               "env_var": field["env_var"]}
              for key, field in fields.items()
              if field["status"] != "ok"]
    if not to_set:
        return None
    prefix = list(command_prefix)
    lang_args = ["--lang", lang] if lang != "ja" else []
    return {
        "sent": False,
        "setup_channel": chan,
        "other_channel": other,
        "other_channel_included_in_setup_approval": False,
        "fields_to_set": to_set,
        "setup_requires_owner_approval": True,
        "value_entered_by_owner_only": True,
        "values_shown": False,
        "first_send_included_in_setup_approval": False,
        "verify_command": shlex.join(
            prefix + ["notify-check", "--channel", chan]
            + lang_args),
    }


def waiting_for_boundary(payload, pending_count,
                         command_prefix=("orina",),
                         check_prefix=None, lang="ja", draft_args=()):
    """ready でも未反応が0件なら、初回送信を待つ形を返す。

    送る下書きが無いのに合成・テスト送信で確かめる形には
    しない。実 boundary / deny / unknown が check で記録されるまで待ち、
    出たら notify-draft で確認して承認を取る。pending_count が
    None (台帳を確認できない) のときは0件とは言わず None。
    明示した置き場はコマンドへ引き継ぎ、別の台帳へ打たせない
    (check は state / baseline も効くため check_prefix で分ける)。
    """
    if (not payload.get("ready") or pending_count != 0):
        return None
    prefix = list(command_prefix)
    check_argv = list(check_prefix) if check_prefix else prefix
    lang_args = ["--lang", lang] if lang != "ja" else []
    return {
        "sent": False,
        "pending_count": 0,
        "synthetic_test_send": False,
        "requires_owner_approval": True,
        "ready_channels": list(payload["ready_channels"]),
        "check_command": shlex.join(check_argv + ["check"]),
        "draft_command": shlex.join(
            prefix + ["notify-draft"] + list(draft_args) + lang_args),
    }


def maintenance_only_review(payload, pending_count, maintenance,
                            command_prefix=("orina",),
                            check_prefix=None, lang="ja",
                            draft_args=()):
    """ready・未反応0件・保守要対応だけの下書きを分けて返す。

    保守のみの下書きは初回送信の対象へ自動では含めない。本人が
    含める (下書き確認→承認→1経路だけへ送信。反応コードと
    再通知予定は無い) か、含めず実 boundary / deny / unknown を待つ
    (合成・テスト送信はしない) かを選ぶ。保守記録を渡して
    おらず要対応か分からない・未反応がある・件数不明・ready
    でないときは None (未測定を要対応なしとは言わない)。
    分類だけを出し、記録パス・値・送信先は出さない。
    """
    if (not payload.get("ready") or pending_count != 0
            or not maintenance
            or not maintenance.get("needs_attention")):
        return None
    prefix = list(command_prefix)
    check_argv = list(check_prefix) if check_prefix else prefix
    lang_args = ["--lang", lang] if lang != "ja" else []
    attention = [name for name in ("backup", "revocation")
                 if (maintenance.get(name) or {}).get(
                     "needs_attention")]
    unmeasured = [name for name in ("backup", "revocation")
                  if maintenance.get(name) is None]
    return {
        "sent": False,
        "pending_count": 0,
        "maintenance_only": True,
        "attention_categories": attention,
        "unmeasured_categories": unmeasured,
        "included_in_first_send_by_default": False,
        "owner_decision_required": True,
        "requires_owner_approval": True,
        "ready_channels": list(payload["ready_channels"]),
        "options": [
            {"choice": "include_as_first_send",
             "draft_command": shlex.join(
                 prefix + ["notify-draft"] + list(draft_args)
                 + lang_args),
             "requires_owner_approval": True,
             "reaction_code": False,
             "renotify_scheduled": False},
            {"choice": "wait_for_boundary",
             "check_command": shlex.join(check_argv + ["check"]),
             "synthetic_test_send": False},
        ],
    }


def pending_review(payload, pending_count,
                   command_prefix=("orina",), lang="ja",
                   draft_args=()):
    """ready かつ未反応ありのとき、下書き確認の1コマンドを返す。

    notify-check の次の一手が素の `orina notify-draft` だけだと、
    明示した置き場 (--config 等) を使った導入では別の設定・
    台帳の下書きを見てしまう。明示した置き場と言語を引き継いだ
    1コマンドを返す。未反応0件・件数不明 (None)・ready でない
    ときは None (0件は waiting_for_boundary の担当)。下書きの
    確認のみで、値・送信先は出さず実送信は本人の承認後。
    """
    if (not payload.get("ready") or not pending_count):
        return None
    prefix = list(command_prefix)
    lang_args = ["--lang", lang] if lang != "ja" else []
    return {
        "sent": False,
        "pending_count": pending_count,
        "requires_owner_approval": True,
        "ready_channels": list(payload["ready_channels"]),
        "draft_command": shlex.join(
            prefix + ["notify-draft"] + list(draft_args) + lang_args),
    }


_DIAGNOSE_TEXT = {
    "ja": {
        "title": "通知送信先の自己診断 (送信していない)",
        "config": "設定ファイル",
        "present": "あり", "absent": "なし",
        "loadable": "読める", "unloadable": "読めない",
        "too_open": "権限が広すぎる (0600 にする)",
        "ready": "送れる形", "not_ready": "まだ送れない",
        "configured_ledger_broken":
            "設定はそろっている (台帳を確認するまでは送れない)",
        "status": {"ok": "設定済み (形は正しい)",
                   "missing": "未設定", "empty": "空",
                   "invalid_shape": "形が違う",
                   "wrong_type": "文字列でない",
                   "unknown": "設定が読めず不明"},
        "source": {"environment": "環境変数", "config": "設定",
                   "none": "取得元なし"},
        "shadowed": "環境変数が設定ファイルの値を隠している",
        "env_empty": "空の環境変数は無視され設定ファイルを見る",
        "both_ready": "送信: Discord / LINE の両方が送れる形でも、"
                      "1回の notify-send で送るのは --channel で"
                      "指定した1経路だけ (既定 discord)。"
                      "もう一方へは送らない。両方へ送るには"
                      "channel を変えて別々に承認・送信する",
        "next": "次",
        "actions": {
            "fix_config": "設定ファイルを読める形に直す",
            "inspect_ledger":
                "台帳チェーンの不一致を確認する "
                "(直るまで送信をしない)",
            "chmod_config_600": "設定ファイルの権限を0600にする",
            "run_notify_draft": "orina notify-draft で本文を確認する",
            "wait_for_boundary":
                "実 boundary / deny / unknown が出るまで初回送信を待つ "
                "(合成・テスト送信はしない)",
            "first_send_requires_owner_approval":
                "初回送信は本人の承認後",
        },
        "waiting": "未反応の boundary / deny / unknown は0件で、送る下書きは"
                   "無い。合成・テスト送信はせず、実 boundary / "
                   "deny / unknown が記録されるまで初回送信は待つ。観測は "
                   "{check} で回す (定期実行を続け、取得先が "
                   "journal でなければ init / check で使った "
                   "--log 等を付ける)。出たら {draft} で本文を"
                   "確認し、本人の承認後に下の手順で送る",
        "maintenance_only": "未反応は0件だが、保守要対応だけの"
                   "下書きがある (要対応分類: {categories})。"
                   "初回送信の対象へ自動では含めない。本人が選ぶ: "
                   "含めるなら {draft} で本文を確認し、承認後に"
                   "ready な1経路だけへ送る (反応コードは無く"
                   "react 不要、再通知の予定も無い)。"
                   "含めないなら合成・テスト送信はせず実 "
                   "boundary / deny / unknown を待ち、観測は {check} で"
                   "続ける{unmeasured}",
        "maintenance_unmeasured": "。未測定の保守分類: "
                   "{categories} (要対応なしとは言わない)",
        "pending_review": "未反応の boundary / deny / unknown が {count} 件"
                          "ある。送る前に下書きを確認する "
                          "(確認のみで送信していない。実送信は"
                          "本人の承認後): {draft}",
        "set_or_fix": "{key} を設定するか形を直す "
                      "(設定キーか環境変数 {env})",
        "first_channel_setup": "まず設定するのは {channel} の1経路だけ"
                   " (項目: {fields})。もう一方はこの設定の承認に"
                   "含めない。値の入力は本人のみで、ここでは表示"
                   "しない。設定の承認は初回送信の承認ではなく、"
                   "設定後に {verify} で ready を確かめてから"
                   "下書き確認と初回送信の承認を改めて取る",
        "chmod_placeholder": "chmod 600 <設定ファイルのパス>",
        "procedure_title": "初回送信の手順 (この診断は送信していない)",
        "procedure": {
            "chmod_config_600": "先に設定ファイルの権限を0600にする: {command}",
            "review_draft": "下書き本文と draft_sha256 を確認する: {command} (下書きが無ければ送るものは無い。check の後に見直す。--limit 等を変えたら送信でも同じ指定にする)",
            "approve_draft_sha256": "確認した本文そのものを本人が承認する (承認なしでは送らない。下書きが変われば確認し直して新しい承認を取る)",
            "send_one_channel": "承認後、ready な経路のうち1つだけへ、確認した draft_sha256 を付けて送る (もう一方へは送らない):",
            "confirm_reaction": "届いたことを送信先で確かめ、通知内の8字コードで反応する: {command} (fix は --fix-kind judgment|wording も付ける)。反応後は {verify} で未反応が減ったか確かめる",
        },
    },
    "en": {
        "title": "Notification destination check (nothing sent)",
        "config": "Config file",
        "present": "present", "absent": "absent",
        "loadable": "loadable", "unloadable": "not loadable",
        "too_open": "permissions too open (use 0600)",
        "ready": "ready to send", "not_ready": "not ready",
        "configured_ledger_broken":
            "configured (cannot send until the ledger is checked)",
        "status": {"ok": "set (shape ok)", "missing": "not set",
                   "empty": "empty", "invalid_shape": "wrong shape",
                   "wrong_type": "not a string",
                   "unknown": "unknown (config unreadable)"},
        "source": {"environment": "environment", "config": "config",
                   "none": "no source"},
        "shadowed": "environment value shadows the config value",
        "env_empty": "empty environment value is ignored; "
                     "config is used",
        "both_ready": "Sending: even when both Discord and LINE "
                      "are ready, one notify-send sends only to "
                      "the single channel named by --channel "
                      "(default discord); the other channel "
                      "receives nothing. To reach both, approve "
                      "and send separately per channel",
        "next": "Next",
        "actions": {
            "fix_config": "make the config file loadable",
            "inspect_ledger":
                "inspect the ledger chain mismatch "
                "(do not send until fixed)",
            "chmod_config_600": "set config file permissions to 0600",
            "run_notify_draft": "review the text with "
                                "orina notify-draft",
            "wait_for_boundary":
                "wait for a real boundary / deny / unknown before the "
                "first send (no synthetic or test send)",
            "first_send_requires_owner_approval":
                "the first send waits for the owner's approval",
        },
        "waiting": "No unreacted boundary / deny / unknown, so there is no "
                   "draft to send. Do not send a synthetic or test "
                   "message; the first send waits until a real "
                   "boundary / deny / unknown is recorded. Keep observing "
                   "with {check} (keep the scheduled runs going; "
                   "if the source is not the journal, add the "
                   "--log etc. used for init / check). When one "
                   "appears, review it with {draft} and, after the "
                   "owner's approval, send it by the procedure "
                   "below",
        "maintenance_only": "No unreacted items, but a "
                   "maintenance-only draft exists (categories "
                   "needing attention: {categories}). It is not "
                   "included in the first send automatically; "
                   "the owner chooses: to include it, review it "
                   "with {draft} and, after approval, send to "
                   "only one ready channel (no reaction code, "
                   "so no react, and no reminder is scheduled); "
                   "to exclude it, send no synthetic or test "
                   "message, wait for a real boundary / deny / unknown, "
                   "and keep observing with {check}{unmeasured}",
        "maintenance_unmeasured": ". Unmeasured maintenance "
                   "categories: {categories} (not the same as "
                   "no attention needed)",
        "pending_review": "{count} unreacted boundary / deny / unknown "
                          "finding(s). Review the draft before "
                          "sending (review only; nothing is sent "
                          "here and the real send waits for the "
                          "owner's approval): {draft}",
        "set_or_fix": "set or fix {key} (config key or "
                      "environment variable {env})",
        "first_channel_setup": "Set up only one channel first: "
                   "{channel} (fields: {fields}). The other "
                   "channel is not included in this setup "
                   "approval. Only the owner enters the values; "
                   "they are not shown here. Approving setup is "
                   "not approving the first send: after setup, "
                   "confirm readiness with {verify}, then review "
                   "the draft and approve the first send afresh",
        "chmod_placeholder": "chmod 600 <config file path>",
        "procedure_title": "First-send procedure (this check sent nothing)",
        "procedure": {
            "chmod_config_600": "first set config permissions to 0600: {command}",
            "review_draft": "review the draft text and its draft_sha256: {command} (with no draft there is nothing to send; re-check after check. If you change --limit etc., use the same options when sending)",
            "approve_draft_sha256": "the owner approves that exact reviewed text (nothing is sent without approval; if the draft changes, review and approve it afresh)",
            "send_one_channel": "after approval, send to only one ready channel with the reviewed draft_sha256 (the other channel receives nothing):",
            "confirm_reaction": "confirm it arrived at the destination and react with the 8-character code in the notification: {command} (for fix, add --fix-kind judgment|wording). Then run {verify} to confirm the unreacted count dropped",
        },
    },
}


def render_delivery_diagnosis(payload, lang="ja"):
    """診断結果を値なしで表示する。"""
    text = _DIAGNOSE_TEXT[lang]
    config = payload["config"]
    lines = [text["title"]]
    config_line = (
        f"{text['config']}: "
        f"{text['present'] if config['present'] else text['absent']}"
        f" / {text['loadable'] if config['loadable'] else text['unloadable']}")
    if config["error"]:
        config_line += f" ({config['error']})"
    if config["permissions"]:
        config_line += f" / {config['permissions']}"
    if config["too_open"]:
        config_line += f" / {text['too_open']}"
    lines.append(config_line)
    env_vars = {key: env for _chan, key, env, _v in DELIVERY_FIELDS}
    for chan in ("discord", "line"):
        if payload["channel"] not in ("all", chan):
            continue
        entry = payload["channels"][chan]
        label = "Discord" if chan == "discord" else "LINE"
        ledger_broken = not (payload.get("ledger") or {}).get(
            "ok", True)
        if entry["ready"] and ledger_broken:
            # 設定のそろいだけを示し、送信可能とは言わない
            state = text["configured_ledger_broken"]
        elif entry["ready"]:
            state = text["ready"]
        else:
            state = text["not_ready"]
        lines.append(f"{label}: {state}")
        for key, field in entry["fields"].items():
            line = (f"  {key}: {text['status'][field['status']]}"
                    f" ({text['source'][field['source']]})")
            if field["shadowed_config"]:
                line += f" / {text['shadowed']}"
            if field["env_empty_ignored"]:
                line += f" / {text['env_empty']}"
            lines.append(line)
    if (payload.get("both_channels_ready")
            and (payload.get("ledger") or {}).get("ok", True)):
        lines.append(text["both_ready"])
    for action in payload["next_actions"]:
        if action.startswith("set_or_fix:"):
            key = action.split(":", 1)[1]
            rendered = text["set_or_fix"].format(
                key=key, env=env_vars[key])
        elif action == "chmod_config_600":
            # doctor と同じく、そのまま打てる形で添える。
            # パスが分からない診断では置き換え先を明示する
            command = (payload.get("chmod_command")
                       or text["chmod_placeholder"])
            rendered = f"{text['actions'][action]} ({command})"
        elif action == "inspect_ledger":
            command = (payload.get("ledger") or {}).get(
                "verify_command")
            rendered = text["actions"][action] + (
                f" ({command})" if command else "")
        else:
            rendered = text["actions"][action]
        lines.append(f"{text['next']}: {rendered}")
    setup = payload.get("first_channel_setup_presentation")
    if setup:
        label = ("Discord" if setup["setup_channel"] == "discord"
                 else "LINE")
        lines.append(text["first_channel_setup"].format(
            channel=label,
            fields=", ".join(f["key"]
                             for f in setup["fields_to_set"]),
            verify=setup["verify_command"]))
    waiting = payload.get("waiting_for_boundary")
    if waiting:
        lines.append(text["waiting"].format(
            check=waiting["check_command"],
            draft=waiting["draft_command"]))
    maint = payload.get("maintenance_only_review")
    if maint:
        options = {o["choice"]: o for o in maint["options"]}
        unmeasured = ""
        if maint["unmeasured_categories"]:
            unmeasured = text["maintenance_unmeasured"].format(
                categories=", ".join(
                    maint["unmeasured_categories"]))
        lines.append(text["maintenance_only"].format(
            categories=", ".join(maint["attention_categories"]),
            draft=options["include_as_first_send"]["draft_command"],
            check=options["wait_for_boundary"]["check_command"],
            unmeasured=unmeasured))
    review = payload.get("pending_review")
    if review:
        lines.append(text["pending_review"].format(
            count=review["pending_count"],
            draft=review["draft_command"]))
    procedure = payload.get("first_send_procedure")
    if procedure:
        lines.append(text["procedure_title"] + ":")
        for step in procedure["steps"]:
            rendered = text["procedure"][step["action"]].format(
                command=step.get("command") or "",
                verify=step.get("verify_command") or "")
            lines.append(f"  {step['order']}. {rendered}")
            for chan, command in (step.get("commands")
                                  or {}).items():
                label = "Discord" if chan == "discord" else "LINE"
                lines.append(f"     {label}: {command}")
    return "\n".join(lines) + "\n"


def delivery_readiness(diagnosis):
    """診断から経路ごとの ready だけを抜く (値・パスは含めない)。

    notify-draft の表示・JSON へ併記し、承認前にどの経路なら
    送れる形か分かるようにするための要約。不足は項目名と状態
    (未設定・形違い等) だけで、値・長さ・指紋・設定パスは
    入れない。診断そのものは送信しない。
    """
    channels = {}
    for chan in ("discord", "line"):
        entry = diagnosis["channels"][chan]
        channels[chan] = {
            "ready": bool(entry["ready"]),
            "fields": {key: field["status"]
                       for key, field in entry["fields"].items()},
        }
    ready_channels = [chan for chan in ("discord", "line")
                      if channels[chan]["ready"]]
    return {
        "sent": False,
        "ready": bool(ready_channels),
        "ready_channels": ready_channels,
        "both_channels_ready": len(ready_channels) == 2,
        "send_scope": "single_channel",
        "default_send_channel": "discord",
        "channels": channels,
    }


_READINESS_TEXT = {
    "ja": {
        "title": "送信経路",
        "ready": "送れる形",
        "not_ready": "まだ送れない",
        "none_ready": "送れる経路はない。不足は "
                      "orina notify-check で見る"
                      " (送信先設定と初回送信は本人の承認後)",
        "some_ready": "初回送信は本人の承認後。"
                      "この表示自体は送信していない",
    },
    "en": {
        "title": "Delivery channels",
        "ready": "ready to send",
        "not_ready": "not ready",
        "none_ready": "No channel is ready. See "
                      "orina notify-check for what is missing "
                      "(setting a destination and the first send "
                      "wait for the owner's approval)",
        "some_ready": "The first send waits for the owner's "
                      "approval; this display sent nothing",
    },
}


def render_delivery_readiness(readiness, lang="ja"):
    """経路ごとの ready を値なしで短く表示する。"""
    text = _READINESS_TEXT[lang]
    status_text = _DIAGNOSE_TEXT[lang]["status"]
    parts = []
    for chan in ("discord", "line"):
        entry = readiness["channels"][chan]
        label = "Discord" if chan == "discord" else "LINE"
        if entry["ready"]:
            parts.append(f"{label}: {text['ready']}")
        else:
            missing = ", ".join(
                f"{key}: {status_text[status]}"
                for key, status in entry["fields"].items()
                if status != "ok")
            part = f"{label}: {text['not_ready']}"
            if missing:
                part += f" ({missing})"
            parts.append(part)
    lines = [f"{text['title']}: " + " / ".join(parts)]
    if readiness["both_channels_ready"]:
        lines.append(_DIAGNOSE_TEXT[lang]["both_ready"])
    if readiness["ready"]:
        lines.append(text["some_ready"])
    else:
        lines.append(text["none_ready"])
    return "\n".join(lines) + "\n"
