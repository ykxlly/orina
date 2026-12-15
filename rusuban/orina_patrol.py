"""Orina 巡回エージェント。

感じる (読み取り巡回) → 判定する (決定的ルール) → 提案する
(対処案と戻し方) までを自動で行う。実行はしない。対処は
本人の承認後にゲート経由で行い、次回巡回で直ったか確かめる。

台帳へは分類と件数だけを残し、生の設定値やアドレスは残さない。
"""

import datetime
import fnmatch
import getpass
import glob
import hashlib
import ipaddress
import json
import os
import re
import secrets
import shutil
import signal
import stat
import statistics
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass, field

from . import (guardian, ledger, orina_restore_record,
               orina_revocation, policy)

SOURCE = "orina:patrol"
ACTOR = "orina"
ACTION = "orina_patrol_finding"
# 復元テスト期限がこの日数以内に来たら巡回所見で案内する
# (通知下書きの保守要対応と同じ7日)。
RESTORE_DUE_SOON_DAYS = 7

JST = datetime.timezone(datetime.timedelta(hours=9))


def _today_date(moment=None):
    """日付のみ項目の「今日」はJST日付と端末現地日の遅い方。

    weekly期間・台帳時刻はJST基準のまま。開始日・実施日・確認日
    のような日付のみの入力は現地日付で書かれるため、JSTより先の
    地域 (UTC+14等) では現地の当日がJSTでは翌日になり、JSTだけで
    判定すると当日の入力が未来扱いになる。逆にJSTより遅れた地域
    ではJST当日が未来扱いにならないよう、遅い方を基準にする。
    moment を渡す場合はそのタイムゾーンを端末現地として扱う。
    """
    if moment is None:
        moment = datetime.datetime.now().astimezone()
    return max(moment.astimezone(JST).date(), moment.date())


# 旧名。基準はJST単独ではなくなったため新規コードでは使わない。
_jst_date = _today_date

# ルールと根拠。判定はここに書かれた条件だけで決まる。
RULES = {
    "R-ORINA-PUBLIC-PORT": (
        "boundary",
        "loopback以外で待ち受けるポートは攻撃面になる"),
    "R-ORINA-SSH-PASSWORD": (
        "boundary",
        "SSHのパスワード認証が有効だと総当たりの対象になる"),
    "R-ORINA-SSH-UNKNOWN": (
        "boundary",
        "SSH設定を確認できない間はパスワード認証が"
        "無効とは言えない"),
    "R-ORINA-LEDGER-BROKEN": (
        "deny",
        "台帳チェーンが切れていると監査の根拠が失われる"),
    "R-ORINA-NO-BASELINE": (
        "boundary",
        "既知接続元の登録がないと普段のログインも異常に見える"),
    "R-ORINA-AUTHORIZED-KEY-NEW": (
        "boundary",
        "登録されていない鍵が authorized_keys にあると、"
        "使われる前から永続化の入口になる"),
    "R-ORINA-AUTHORIZED-KEY-UNKNOWN": (
        "boundary",
        "authorized_keys を確認できない間は未登録の鍵が"
        "無いとは言えない"),
    "R-ORINA-USER-UNIT-NEW": (
        "boundary",
        "登録されていない systemd user ユニットや既存ユニットの"
        "書き換えは、ログインなしに定期実行される永続化になる"),
    "R-ORINA-USER-UNIT-UNKNOWN": (
        "boundary",
        "systemd user ユニットを確認できない間は未登録の"
        "ユニットが無いとは言えない"),
    "R-ORINA-CRONTAB-NEW": (
        "boundary",
        "登録されていない crontab の行や既存行の書き換えは、"
        "実行時刻が来るまで見えない定期実行の永続化になる"),
    "R-ORINA-CRONTAB-UNKNOWN": (
        "boundary",
        "crontab を確認できない間は未登録の行が無いとは言えない"),
    "R-ORINA-SHELL-RC-NEW": (
        "boundary",
        "登録されていないシェル起動ファイルの行や既存行の"
        "書き換えは、次にシェルを開いたときに実行される"
        "永続化になる"),
    "R-ORINA-SHELL-RC-UNKNOWN": (
        "boundary",
        "シェル起動ファイルを確認できない間は未登録の行が"
        "無いとは言えない"),
    "R-ORINA-AUTOSTART-NEW": (
        "boundary",
        "登録されていない XDG autostart の項目や既存項目の"
        "書き換えは、次にデスクトップへログインしたときに"
        "実行される永続化になる"),
    "R-ORINA-AUTOSTART-UNKNOWN": (
        "boundary",
        "XDG autostart を確認できない間は未登録の項目が"
        "無いとは言えない"),
    "R-ORINA-GIT-CONFIG-NEW": (
        "boundary",
        "登録されていない git 設定の実行系キーや既存キーの"
        "書き換えは、次に git を使ったときにコマンドが"
        "実行される永続化になる"),
    "R-ORINA-GIT-CONFIG-UNKNOWN": (
        "boundary",
        "git 設定を確認できない間は未登録の実行系キーが"
        "無いとは言えない"),
    "R-ORINA-ENVIRONMENT-D-NEW": (
        "boundary",
        "登録されていない environment.d の危険な環境変数や"
        "既存変数の書き換えは、次のログインから全体へ"
        "効く永続化・注入になる"),
    "R-ORINA-ENVIRONMENT-D-UNKNOWN": (
        "boundary",
        "environment.d を確認できない間は未登録の危険な"
        "環境変数が無いとは言えない"),
    "R-ORINA-SSH-CONFIG-NEW": (
        "boundary",
        "登録されていない SSH クライアント設定の実行系指令や"
        "既存指令の書き換えは、次に ssh を使ったときに"
        "コマンドが実行される永続化になる"),
    "R-ORINA-SSH-CONFIG-UNKNOWN": (
        "boundary",
        "SSH クライアント設定を確認できない間は未登録の"
        "実行系指令が無いとは言えない"),
    "R-ORINA-DBUS-SERVICE-NEW": (
        "boundary",
        "登録されていない D-Bus ユーザーサービスや既存"
        "サービスの Exec 書き換えは、その名前への呼び出しで"
        "コマンドが実行される永続化になる"),
    "R-ORINA-DBUS-SERVICE-UNKNOWN": (
        "boundary",
        "D-Bus ユーザーサービスを確認できない間は未登録の"
        "サービスが無いとは言えない"),
    "R-ORINA-DESKTOP-ENTRY-NEW": (
        "boundary",
        "登録されていないデスクトップ項目や既存アプリの"
        "Exec 書き換え・既定ハンドラ変更は、ランチャーや"
        "ファイルを開く操作でコマンドが実行される永続化に"
        "なる"),
    "R-ORINA-DESKTOP-ENTRY-UNKNOWN": (
        "boundary",
        "デスクトップ項目を確認できない間は未登録の項目が"
        "無いとは言えない"),
    "R-ORINA-PYTHON-STARTUP-NEW": (
        "boundary",
        "登録されていない Python 起動時実行 (.pth の import 行・"
        "usercustomize.py 等) や既存の書き換えは、次に Python を"
        "使ったときにコードが実行される永続化になる"),
    "R-ORINA-PYTHON-STARTUP-UNKNOWN": (
        "boundary",
        "Python 起動時実行の置き場を確認できない間は未登録の"
        "実行コードが無いとは言えない"),
    "R-ORINA-NATIVE-MESSAGING-NEW": (
        "boundary",
        "登録されていない Native Messaging ホスト定義や既存"
        "定義の path 書き換え・許可拡張機能の追加は、拡張機能"
        "が接続したときにローカル実行ファイルが起動される"
        "永続化になる"),
    "R-ORINA-NATIVE-MESSAGING-UNKNOWN": (
        "boundary",
        "Native Messaging ホスト定義を確認できない間は未登録"
        "の定義が無いとは言えない"),
    "R-ORINA-FISH-STARTUP-NEW": (
        "boundary",
        "登録されていない fish 起動ファイル (config.fish・"
        "conf.d・functions) の行や既存行の書き換えは、次に "
        "fish を開いたときにコマンドが実行される永続化に"
        "なる"),
    "R-ORINA-FISH-STARTUP-UNKNOWN": (
        "boundary",
        "fish 起動ファイルを確認できない間は未登録の行が"
        "無いとは言えない"),
    "R-ORINA-GRADLE-INIT-NEW": (
        "boundary",
        "登録されていない Gradle 初期化スクリプト "
        "(~/.gradle/init.gradle・init.d) の行や既存行の"
        "書き換えは、次に Gradle を実行したときにコードが"
        "実行される永続化になる"),
    "R-ORINA-GRADLE-INIT-UNKNOWN": (
        "boundary",
        "Gradle 初期化スクリプトを確認できない間は未登録の"
        "行が無いとは言えない"),
    "R-ORINA-EDITOR-STARTUP-NEW": (
        "boundary",
        "登録されていないエディタ起動ファイル (.vimrc・"
        "nvim init/plugin・Emacs init) の行や既存行の"
        "書き換えは、次にエディタを開いたときにコードが"
        "実行される永続化になる"),
    "R-ORINA-EDITOR-STARTUP-UNKNOWN": (
        "boundary",
        "エディタ起動ファイルを確認できない間は未登録の"
        "行が無いとは言えない"),
    "R-ORINA-TERMINAL-STARTUP-NEW": (
        "boundary",
        "登録されていない tmux/screen 起動ファイル "
        "(.tmux.conf・.screenrc) の行や既存行の"
        "書き換えは、次に tmux/screen を開いたときに"
        "コードが実行される永続化になる"),
    "R-ORINA-TERMINAL-STARTUP-UNKNOWN": (
        "boundary",
        "tmux/screen 起動ファイルを確認できない間は"
        "未登録の行が無いとは言えない"),
    "R-ORINA-CREDENTIAL-EXEC-NEW": (
        "boundary",
        "登録されていないクラウドCLI資格情報の実行系設定 "
        "(AWS credential_process・kubeconfig exec・Docker "
        "credential helper) の追加・書き換えは、次にCLIを"
        "使ったときにローカルコマンドが実行される永続化に"
        "なる"),
    "R-ORINA-CREDENTIAL-EXEC-UNKNOWN": (
        "boundary",
        "クラウドCLI資格情報の実行系設定を確認できない間は"
        "未登録の設定が無いとは言えない"),
    "R-ORINA-SESSION-STARTUP-NEW": (
        "boundary",
        "登録されていないログイン時起動スクリプト "
        "(.xprofile・.xinitrc・plasma-workspace・"
        "autostart-scripts) の行や既存行の書き換えは、"
        "次のログイン時にコードが実行される永続化になる"),
    "R-ORINA-SESSION-STARTUP-UNKNOWN": (
        "boundary",
        "ログイン時起動スクリプトを確認できない間は未登録の"
        "行が無いとは言えない"),
    "R-ORINA-SYSTEMD-GENERATOR-NEW": (
        "boundary",
        "登録されていない systemd user generator "
        "(user-generators・user-environment-generators) の"
        "追加・書き換えは、次のログイン時にコードが"
        "実行される永続化になる"),
    "R-ORINA-SYSTEMD-GENERATOR-UNKNOWN": (
        "boundary",
        "systemd user generator を確認できない間は未登録の"
        "実行ファイルが無いとは言えない"),
    "R-ORINA-PACKAGE-CONFIG-NEW": (
        "boundary",
        "登録されていないパッケージマネージャ取得先設定 "
        "(pip・uv・npm・Cargo・RubyGems・conda) の"
        "追加・書き換えは、次に install するときに"
        "攻撃者の配布元から取り込む入口になる"),
    "R-ORINA-PACKAGE-CONFIG-UNKNOWN": (
        "boundary",
        "パッケージ取得先設定を確認できない間は未登録の"
        "取得先が無いとは言えない"),
    "R-ORINA-ALT-SHELL-STARTUP-NEW": (
        "boundary",
        "登録されていない PowerShell・Nushell・xonsh・"
        "Elvish 起動ファイルの行や既存行の書き換えは、"
        "次にそのシェルを開いたときにコードが実行される"
        "永続化になる"),
    "R-ORINA-ALT-SHELL-STARTUP-UNKNOWN": (
        "boundary",
        "PowerShell・Nushell・xonsh・Elvish 起動ファイルを"
        "確認できない間は未登録の行が無いとは言えない"),
    "R-ORINA-WINDOWS-AUTOSTART-NEW": (
        "boundary",
        "登録されていない Windows 自動起動項目 "
        "(レジストリ Run/RunOnce・スタートアップフォルダ) "
        "の追加・書き換えは、次のログインでコードが"
        "実行される永続化になる"),
    "R-ORINA-WINDOWS-AUTOSTART-UNKNOWN": (
        "boundary",
        "Windows 自動起動項目を確認できない間は未登録の"
        "項目が無いとは言えない"),
    "R-ORINA-WINDOWS-TASKS-NEW": (
        "boundary",
        "登録されていない Windows タスク定義 "
        "(タスクスケジューラ) の追加・書き換えは、"
        "次のトリガーでコードが実行される永続化になる"),
    "R-ORINA-WINDOWS-TASKS-UNKNOWN": (
        "boundary",
        "Windows タスク定義を確認できない間は未登録の"
        "タスクが無いとは言えない"),
    "R-ORINA-WINDOWS-SERVICES-NEW": (
        "boundary",
        "登録されていない Windows サービス登録の追加・"
        "書き換えは、次の起動で強い権限のコード実行に"
        "なる永続化になる"),
    "R-ORINA-WINDOWS-SERVICES-UNKNOWN": (
        "boundary",
        "Windows サービス登録を確認できない間は未登録の"
        "サービスが無いとは言えない"),
    "R-ORINA-WINDOWS-REGISTRY-PERSISTENCE-NEW": (
        "boundary",
        "登録されていない Windows レジストリ永続化項目 "
        "(Winlogon・IFEO Debugger・AppInit_DLLs・"
        "Active Setup・BootExecute・LSA パッケージ) の"
        "追加・書き換えは、次のログイン・起動でコードが"
        "実行される永続化になる"),
    "R-ORINA-WINDOWS-WMI-PERSISTENCE-NEW": (
        "boundary",
        "登録されていない Windows WMI イベント購読は、条件が"
        "成立したときにコマンド・スクリプトが実行される"
        "永続化になる"),
    "R-ORINA-WINDOWS-WMI-PERSISTENCE-UNKNOWN": (
        "boundary",
        "Windows WMI イベント購読を確認できない間は未登録の"
        "購読が無いとは言えない"),
    "R-ORINA-LD-PRELOAD-NEW": (
        "boundary",
        "登録されていない ld.so.preload・検索パス項目は、"
        "動的リンクする全プログラムへの注入・解決先変更に"
        "なる"),
    "R-ORINA-LD-PRELOAD-UNKNOWN": (
        "boundary",
        "ld.so.preload・検索パスを確認できない間は未登録の"
        "項目が無いとは言えない"),
    "R-ORINA-SYSTEM-CRON-NEW": (
        "boundary",
        "登録されていないシステム cron の行・実行スクリプト"
        "や既存項目の書き換えは、root 等で定期実行される"
        "永続化になる"),
    "R-ORINA-SYSTEM-CRON-UNKNOWN": (
        "boundary",
        "システム cron を確認できない間は未登録の項目が"
        "無いとは言えない"),
    "R-ORINA-SYSTEM-UNIT-NEW": (
        "boundary",
        "登録されていないシステム systemd ユニット・有効化"
        "リンク・drop-in や既存ユニットの書き換えは、root 等"
        "で起動・定期実行される永続化になる"),
    "R-ORINA-SYSTEM-UNIT-UNKNOWN": (
        "boundary",
        "システム systemd ユニットを確認できない間は未登録の"
        "項目が無いとは言えない"),
    "R-ORINA-PAM-CONFIG-NEW": (
        "boundary",
        "登録されていない PAM 設定 (/etc/pam.d・"
        "/etc/security) の行や既存行の書き換えは、次の"
        "認証で任意コマンド実行・認証迂回になる"),
    "R-ORINA-PAM-CONFIG-UNKNOWN": (
        "boundary",
        "PAM 設定を確認できない間は未登録の項目が無いとは"
        "言えない"),
    "R-ORINA-SUDOERS-CONFIG-NEW": (
        "boundary",
        "登録されていない sudoers (/etc/sudoers・"
        "/etc/sudoers.d) の行や既存行の書き換えは、次の "
        "sudo で無言で root 権限が開く永続化になる"),
    "R-ORINA-SUDOERS-CONFIG-UNKNOWN": (
        "boundary",
        "sudoers を確認できない間は未登録の項目が無いとは"
        "言えない"),
    "R-ORINA-PRIVILEGED-ACCOUNT-NEW": (
        "boundary",
        "登録されていない特権アカウント項目 (/etc/passwd の"
        "uid 0・ログイン可能アカウント、/etc/group の特権"
        "グループ) は、次のログインから無言で特権が開く"),
    "R-ORINA-PRIVILEGED-ACCOUNT-UNKNOWN": (
        "boundary",
        "/etc/passwd・/etc/group を確認できない間は未登録の"
        "特権アカウント項目が無いとは言えない"),
    "R-ORINA-UDEV-RULE-NEW": (
        "boundary",
        "登録されていない udev ルール (/etc・/run・"
        "/usr/local/lib の udev/rules.d) の行や既存行の"
        "書き換えは、次のデバイスイベントで root として"
        "無言でコマンドが走る永続化になる"),
    "R-ORINA-UDEV-RULE-UNKNOWN": (
        "boundary",
        "udev ルールを確認できない間は未登録の項目が"
        "無いとは言えない"),
    "R-ORINA-KERNEL-MODULE-CONFIG-NEW": (
        "boundary",
        "登録されていないカーネルモジュール設定 "
        "(modprobe.d・modules-load.d・/etc/modules) の行や"
        "既存行の書き換えは、モジュール読み込み・起動時に"
        "root として無言でコマンドが走る永続化になる"),
    "R-ORINA-KERNEL-MODULE-CONFIG-UNKNOWN": (
        "boundary",
        "カーネルモジュール設定を確認できない間は未登録の"
        "項目が無いとは言えない"),
    "R-ORINA-APT-CONFIG-NEW": (
        "boundary",
        "登録されていない apt 設定 (/etc/apt/apt.conf・"
        "apt.conf.d) の行や既存行の書き換えは、次に apt を"
        "実行したときに root として無言でコマンドが走る"
        "永続化や、更新の入手経路の書き換えになる"),
    "R-ORINA-APT-CONFIG-UNKNOWN": (
        "boundary",
        "apt 設定を確認できない間は未登録の項目が"
        "無いとは言えない"),
    "R-ORINA-SYSTEM-SHELL-STARTUP-NEW": (
        "boundary",
        "登録されていないシステム共通シェル起動ファイル "
        "(/etc/profile・profile.d・bash.bashrc・zsh・fish) "
        "の行や既存行の書き換えは、root を含む全ユーザーの"
        "次回ログイン・シェル起動で無言でコマンドが走る"
        "永続化になる"),
    "R-ORINA-SYSTEM-SHELL-STARTUP-UNKNOWN": (
        "boundary",
        "システム共通シェル起動ファイルを確認できない間は"
        "未登録の項目が無いとは言えない"),
    "R-ORINA-CA-TRUST-NEW": (
        "boundary",
        "登録されていないローカルCA証明書 "
        "(/usr/local/share/ca-certificates 等) の追加や"
        "選択設定の書き換えは、偽サイトの証明書まで"
        "信頼させる中間者攻撃の足場になる"),
    "R-ORINA-CA-TRUST-UNKNOWN": (
        "boundary",
        "ローカルCA信頼アンカーを確認できない間は"
        "未登録の項目が無いとは言えない"),
    "R-ORINA-NAME-RESOLUTION-NEW": (
        "boundary",
        "登録されていない名前解決設定 (/etc/hosts・"
        "resolv.conf・nsswitch.conf・systemd-resolved) "
        "の行や既存行の書き換えは、全アプリを偽の"
        "接続先へ誘導する足場になる"),
    "R-ORINA-NAME-RESOLUTION-UNKNOWN": (
        "boundary",
        "名前解決設定を確認できない間は未登録の項目が"
        "無いとは言えない"),
    "R-ORINA-SYSTEM-PACKAGE-REPOS-NEW": (
        "boundary",
        "登録されていないシステムパッケージ取得先 "
        "(apt sources・dnf/yum・pacman・apk 等) の行や"
        "既存行の書き換えは、次回更新で偽パッケージを"
        "root 権限の導入経路へ入れる足場になる"),
    "R-ORINA-SYSTEM-PACKAGE-REPOS-UNKNOWN": (
        "boundary",
        "システムパッケージ取得先を確認できない間は"
        "未登録の項目が無いとは言えない"),
    "R-ORINA-SYSTEM-GENERATORS-NEW": (
        "boundary",
        "登録されていないシステム systemd generator "
        "(/etc/systemd の system-generators・"
        "system-environment-generators 等) は、起動・"
        "daemon-reload 時に root で実行される足場になる"),
    "R-ORINA-SYSTEM-GENERATORS-UNKNOWN": (
        "boundary",
        "システム systemd generator を確認できない間は"
        "未登録の実行ファイルが無いとは言えない"),
    "R-ORINA-POLKIT-RULES-NEW": (
        "boundary",
        "登録されていない polkit ルール "
        "(/etc/polkit-1/rules.d・localauthority 等) の"
        "追加や既存の書き換えは、特権操作の認証を素通し"
        "にする足場になる"),
    "R-ORINA-POLKIT-RULES-UNKNOWN": (
        "boundary",
        "polkit ルールを確認できない間は未登録のルールが"
        "無いとは言えない"),
    "R-ORINA-NETWORK-HOOKS-NEW": (
        "boundary",
        "登録されていないネットワーク接続時フック "
        "(NetworkManager dispatcher・ifupdown・dhclient・"
        "ppp 等) の追加や既存の書き換えは、接続のたびに "
        "root で実行される足場になる"),
    "R-ORINA-NETWORK-HOOKS-UNKNOWN": (
        "boundary",
        "ネットワーク接続時フックを確認できない間は"
        "未登録のフックが無いとは言えない"),
    "R-ORINA-LOGROTATE-CONFIG-NEW": (
        "boundary",
        "登録されていない logrotate 設定 "
        "(/etc/logrotate.conf・logrotate.d) の追加や"
        "既存の書き換えは、postrotate 等のスクリプトが"
        "ローテーション時に root で実行される足場になる"),
    "R-ORINA-LOGROTATE-CONFIG-UNKNOWN": (
        "boundary",
        "logrotate 設定を確認できない間は未登録の"
        "スクリプトが無いとは言えない"),
    "R-ORINA-SYSCTL-CONFIG-NEW": (
        "boundary",
        "登録されていない sysctl 設定 "
        "(/etc/sysctl.conf・sysctl.d) の追加や既存の"
        "書き換えは、kernel.core_pattern 等を通じて "
        "root 実行の足場になる"),
    "R-ORINA-SYSCTL-CONFIG-UNKNOWN": (
        "boundary",
        "sysctl 設定を確認できない間は未登録の設定が"
        "無いとは言えない"),
    "R-ORINA-SYSV-INIT-NEW": (
        "boundary",
        "登録されていない SysV init スクリプト "
        "(/etc/init.d・rc*.d・rc.local) の追加や既存の"
        "書き換えは、起動時に root で実行される足場になる"),
    "R-ORINA-SYSV-INIT-UNKNOWN": (
        "boundary",
        "SysV init スクリプトを確認できない間は未登録の"
        "スクリプトが無いとは言えない"),
    "R-ORINA-TMPFILES-SYSUSERS-NEW": (
        "boundary",
        "登録されていない tmpfiles/sysusers 設定 "
        "(tmpfiles.d・sysusers.d) の追加や既存の書き換えは、"
        "起動時に root でファイル作成・権限調整や"
        "アカウント作成・グループ所属追加が行われる"
        "足場になる"),
    "R-ORINA-TMPFILES-SYSUSERS-UNKNOWN": (
        "boundary",
        "tmpfiles/sysusers 設定を確認できない間は未登録の"
        "設定が無いとは言えない"),
    "R-ORINA-BOOT-HOOKS-NEW": (
        "boundary",
        "登録されていない起動イメージ生成フック "
        "(initramfs-tools・dracut・kernel-install) の追加や"
        "既存の書き換えは、カーネル更新・再生成時に root で"
        "実行され初期 RAM ディスクへ入り込む足場になる"),
    "R-ORINA-BOOT-HOOKS-UNKNOWN": (
        "boundary",
        "起動イメージ生成フックを確認できない間は未登録の"
        "フックが無いとは言えない"),
    "R-ORINA-BOOT-LOADER-NEW": (
        "boundary",
        "登録されていないブートローダー設定 (grub.d・"
        "/etc/default/grub・systemd-boot エントリ等) の追加や"
        "既存の書き換えは、grub-mkconfig 時に root で実行され"
        "たり次回起動のカーネル・起動引数を差し替えられたり"
        "する足場になる"),
    "R-ORINA-BOOT-LOADER-UNKNOWN": (
        "boundary",
        "ブートローダー設定を確認できない間は未登録の設定が"
        "無いとは言えない"),
    "R-ORINA-MOTD-SCRIPTS-NEW": (
        "boundary",
        "登録されていない MOTD スクリプト "
        "(/etc/update-motd.d) の追加や既存の書き換えは、"
        "ログイン時に pam_motd が root で実行する足場に"
        "なる"),
    "R-ORINA-MOTD-SCRIPTS-UNKNOWN": (
        "boundary",
        "MOTD スクリプトを確認できない間は未登録の"
        "スクリプトが無いとは言えない"),
    "R-ORINA-BINFMT-CONFIG-NEW": (
        "boundary",
        "登録されていない binfmt 設定 (binfmt.d) の追加や"
        "既存の書き換えは、一致するバイナリ形式の実行時に"
        "指定インタプリタを起動する足場になる"),
    "R-ORINA-BINFMT-CONFIG-UNKNOWN": (
        "boundary",
        "binfmt 設定を確認できない間は未登録の設定が"
        "無いとは言えない"),
    "R-ORINA-SCHEDULED-JOBS-NEW": (
        "boundary",
        "登録されていない at ジョブや incron テーブルの"
        "追加・書き換えは、予約時刻やファイルイベントで"
        "実行される足場になる"),
    "R-ORINA-SCHEDULED-JOBS-UNKNOWN": (
        "boundary",
        "at/incron を確認できない間は未登録のジョブが"
        "無いとは言えない"),
    "R-ORINA-LAUNCHD-JOBS-NEW": (
        "boundary",
        "登録されていない macOS launchd ジョブ "
        "(LaunchAgents/Daemons) の追加・書き換えは、"
        "ログイン・起動で実行される足場になる"),
    "R-ORINA-LAUNCHD-JOBS-UNKNOWN": (
        "boundary",
        "launchd ジョブを確認できない間は未登録の"
        "ジョブが無いとは言えない"),
    "R-ORINA-AUDIT-CONFIG-NEW": (
        "boundary",
        "登録されていない Linux 監査設定 (auditd・"
        "ルール・プラグイン) の追加・書き換えは、監査の"
        "無効化・除外や root 実行の足場になる"),
    "R-ORINA-AUDIT-CONFIG-UNKNOWN": (
        "boundary",
        "監査設定を確認できない間は未登録の項目が"
        "無いとは言えない"),
    "R-ORINA-SYSLOG-CONFIG-NEW": (
        "boundary",
        "登録されていないログデーモン設定 (rsyslog・"
        "syslog-ng) の追加・書き換えは、プログラム実行や"
        "ログ抑止・転送の足場になる"),
    "R-ORINA-SYSLOG-CONFIG-UNKNOWN": (
        "boundary",
        "ログデーモン設定を確認できない間は未登録の項目が"
        "無いとは言えない"),
    "R-ORINA-FIREWALL-CONFIG-NEW": (
        "boundary",
        "登録されていないファイアウォール設定 (nftables・"
        "iptables・ufw・firewalld) の追加・書き換えは、"
        "待ち受けを増やさずに外から届く範囲を広げる"),
    "R-ORINA-FIREWALL-CONFIG-UNKNOWN": (
        "boundary",
        "ファイアウォール設定を確認できない間は未登録の"
        "項目が無いとは言えない"),
    "R-ORINA-VPN-CONFIG-NEW": (
        "boundary",
        "登録されていない VPN 設定 (WireGuard・OpenVPN・"
        "strongSwan) の追加・書き換えは、接続時に root で"
        "実行されたり通信の行き先を変えたりする"),
    "R-ORINA-VPN-CONFIG-UNKNOWN": (
        "boundary",
        "VPN 設定を確認できない間は未登録の項目が無いとは"
        "言えない"),
    "R-ORINA-FAIL2BAN-CONFIG-NEW": (
        "boundary",
        "登録されていない fail2ban 設定 (jail・action・"
        "filter) の追加・書き換えは、遮断時に root で"
        "実行されたり自動遮断を外したりする"),
    "R-ORINA-FAIL2BAN-CONFIG-UNKNOWN": (
        "boundary",
        "fail2ban 設定を確認できない間は未登録の項目が"
        "無いとは言えない"),
    "R-ORINA-CLOUD-INIT-CONFIG-NEW": (
        "boundary",
        "登録されていない cloud-init 設定 (cloud.cfg・"
        "cloud.cfg.d) の追加・書き換えは、起動時に root で"
        "実行されたりアカウント・鍵を足したりする"),
    "R-ORINA-CLOUD-INIT-CONFIG-UNKNOWN": (
        "boundary",
        "cloud-init 設定を確認できない間は未登録の項目が"
        "無いとは言えない"),
    "R-ORINA-CONTAINER-RUNTIME-CONFIG-NEW": (
        "boundary",
        "登録されていないコンテナ実行基盤設定 (Docker・"
        "containerd・Podman) の追加・書き換えは、認証なし"
        "公開や実行先・取得先の乗っ取りにつながる"),
    "R-ORINA-CONTAINER-RUNTIME-CONFIG-UNKNOWN": (
        "boundary",
        "コンテナ実行基盤設定を確認できない間は未登録の"
        "項目が無いとは言えない"),
    "R-ORINA-MAIL-CONFIG-NEW": (
        "boundary",
        "登録されていないメール転送・配送設定 "
        "(etc/aliases・etc/postfix・etc/dovecot) の"
        "追加や既存の書き換えは、受信メールでコマンドを"
        "実行したり転送先を乗っ取ったりする足場になる"),
    "R-ORINA-MAIL-CONFIG-UNKNOWN": (
        "boundary",
        "メール転送・配送設定を確認できない間は未登録の"
        "項目が無いとは言えない"),
    "R-ORINA-WEB-SERVER-CONFIG-NEW": (
        "boundary",
        "登録されていないWebサーバー設定 "
        "(etc/nginx・etc/apache2・etc/httpd・etc/caddy・"
        "etc/lighttpd) の追加や既存の書き換えは、配信先・"
        "proxy先・公開範囲・認証を乗っ取る足場になる"),
    "R-ORINA-WEB-SERVER-CONFIG-UNKNOWN": (
        "boundary",
        "Webサーバー設定を確認できない間は未登録の"
        "項目が無いとは言えない"),
    "R-ORINA-DATABASE-CONFIG-NEW": (
        "boundary",
        "登録されていないDBサーバー設定 "
        "(etc/redis・etc/postgresql・etc/mysql・"
        "etc/mongod.conf・etc/elasticsearch) の追加や"
        "既存の書き換えは、認証方式・公開範囲・実行"
        "モジュールを乗っ取る足場になる"),
    "R-ORINA-DATABASE-CONFIG-UNKNOWN": (
        "boundary",
        "DBサーバー設定を確認できない間は未登録の"
        "項目が無いとは言えない"),
    "R-ORINA-DIRECTORY-SERVICE-CONFIG-NEW": (
        "boundary",
        "登録されていないディレクトリ認証設定 "
        "(etc/sssd・etc/krb5.conf・etc/ldap.conf・"
        "etc/nslcd.conf) の追加や既存の書き換えは、"
        "認証先・TLS検証を乗っ取る足場になる"),
    "R-ORINA-DIRECTORY-SERVICE-CONFIG-UNKNOWN": (
        "boundary",
        "ディレクトリ認証設定を確認できない間は未登録の"
        "項目が無いとは言えない"),
    "R-ORINA-DISPLAY-MANAGER-CONFIG-NEW": (
        "boundary",
        "登録されていないディスプレイマネージャー設定 "
        "(etc/gdm3・etc/sddm.conf・etc/lightdm・"
        "etc/greetd) の追加や既存の書き換えは、"
        "自動ログインやログイン時実行を仕込む足場になる"),
    "R-ORINA-DISPLAY-MANAGER-CONFIG-UNKNOWN": (
        "boundary",
        "ディスプレイマネージャー設定を確認できない間は"
        "未登録の項目が無いとは言えない"),
    "R-ORINA-FILE-SHARING-CONFIG-NEW": (
        "boundary",
        "登録されていないファイル共有設定 "
        "(etc/exports・etc/samba/smb.conf・"
        "etc/vsftpd.conf・etc/proftpd) の追加や"
        "既存の書き換えは、公開範囲や匿名アクセスを"
        "広げる足場になる"),
    "R-ORINA-FILE-SHARING-CONFIG-UNKNOWN": (
        "boundary",
        "ファイル共有設定を確認できない間は"
        "未登録の項目が無いとは言えない"),
    "R-ORINA-PROXY-CONFIG-NEW": (
        "boundary",
        "登録されていないプロキシ設定 "
        "(etc/squid・etc/haproxy・etc/privoxy・"
        "etc/tinyproxy) の追加や既存の書き換えは、"
        "中継範囲や転送先を変える足場になる"),
    "R-ORINA-PROXY-CONFIG-UNKNOWN": (
        "boundary",
        "プロキシ設定を確認できない間は"
        "未登録の項目が無いとは言えない"),
    "R-ORINA-DNS-SERVER-CONFIG-NEW": (
        "boundary",
        "登録されていないDNSサーバー設定 "
        "(etc/bind・etc/unbound・etc/dnsmasq・"
        "etc/powerdns) の追加や既存の書き換えは、"
        "名前解決の行き先や再帰許可範囲を変える足場になる"),
    "R-ORINA-DNS-SERVER-CONFIG-UNKNOWN": (
        "boundary",
        "DNSサーバー設定を確認できない間は"
        "未登録の項目が無いとは言えない"),
    "R-ORINA-DHCP-SERVER-CONFIG-NEW": (
        "boundary",
        "登録されていないDHCPサーバー設定 "
        "(etc/dhcp・etc/kea) の追加や既存の書き換えは、"
        "配布先やPXE起動先を変える足場になる"),
    "R-ORINA-DHCP-SERVER-CONFIG-UNKNOWN": (
        "boundary",
        "DHCPサーバー設定を確認できない間は"
        "未登録の項目が無いとは言えない"),
    "R-ORINA-TIME-SYNC-CONFIG-NEW": (
        "boundary",
        "登録されていない時刻同期設定 "
        "(etc/chrony・etc/ntp.conf・etc/systemd/timesyncd.conf) の追加や既存の書き換えは、"
        "時刻の供給元や許容範囲を変える足場になる"),
    "R-ORINA-TIME-SYNC-CONFIG-UNKNOWN": (
        "boundary",
        "時刻同期設定を確認できない間は"
        "未登録の項目が無いとは言えない"),
    "R-ORINA-BACKUP-CONFIG-NEW": (
        "boundary",
        "登録されていないバックアップ設定 "
        "(etc/borgmatic・etc/rclone.conf・etc/rsnapshot.conf) の追加や既存の書き換えは、"
        "保存先や対象範囲を変える足場になる"),
    "R-ORINA-BACKUP-CONFIG-UNKNOWN": (
        "boundary",
        "バックアップ設定を確認できない間は"
        "未登録の項目が無いとは言えない"),
    "R-ORINA-MONITORING-CONFIG-NEW": (
        "boundary",
        "登録されていない監視設定 "
        "(etc/snmp・etc/zabbix・etc/telegraf) の追加や既存の書き換えは、"
        "遠隔実行の入口や計測データの行き先を変える足場になる"),
    "R-ORINA-MONITORING-CONFIG-UNKNOWN": (
        "boundary",
        "監視設定を確認できない間は"
        "未登録の項目が無いとは言えない"),
    "R-ORINA-MESSAGE-BROKER-CONFIG-NEW": (
        "boundary",
        "登録されていないメッセージ基盤設定 "
        "(etc/mosquitto・etc/rabbitmq・etc/kafka) の追加や既存の書き換えは、"
        "匿名接続や認証方式を変える足場になる"),
    "R-ORINA-MESSAGE-BROKER-CONFIG-UNKNOWN": (
        "boundary",
        "メッセージ基盤設定を確認できない間は"
        "未登録の項目が無いとは言えない"),
    "R-ORINA-CI-RUNNER-CONFIG-NEW": (
        "boundary",
        "登録されていないCIランナー設定 "
        "(etc/gitlab-runner・etc/buildkite-agent・etc/circleci-runner) の追加や既存の書き換えは、"
        "ジョブの実行方式や特権を変える足場になる"),
    "R-ORINA-CI-RUNNER-CONFIG-UNKNOWN": (
        "boundary",
        "CIランナー設定を確認できない間は"
        "未登録の項目が無いとは言えない"),
    "R-ORINA-MAC-POLICY-CONFIG-NEW": (
        "boundary",
        "登録されていない強制アクセス制御設定 "
        "(etc/apparmor.d・etc/selinux) の追加や既存の書き換えは、"
        "カーネルの強制を外す足場になる"),
    "R-ORINA-MAC-POLICY-CONFIG-UNKNOWN": (
        "boundary",
        "強制アクセス制御設定を確認できない間は"
        "未登録の項目が無いとは言えない"),
    "R-ORINA-PACKAGE-SIGNING-KEYS-NEW": (
        "boundary",
        "登録されていないパッケージ署名鍵 "
        "(etc/apt/trusted.gpg.d・etc/apt/keyrings・"
        "etc/pki/rpm-gpg) の追加や差し替えは、"
        "その鍵で署名したパッケージを正規扱いにする足場になる"),
    "R-ORINA-PACKAGE-SIGNING-KEYS-UNKNOWN": (
        "boundary",
        "パッケージ署名鍵を確認できない間は"
        "未登録の項目が無いとは言えない"),
    "R-ORINA-ACCOUNT-DEFAULTS-NEW": (
        "boundary",
        "登録されていないアカウント作成時の既定値 "
        "(etc/login.defs・etc/default/useradd・"
        "etc/adduser.conf・etc/skel) の追加や既存の"
        "書き換えは、次に作るアカウントへ弱い既定や"
        "永続化を移す足場になる"),
    "R-ORINA-ACCOUNT-DEFAULTS-UNKNOWN": (
        "boundary",
        "アカウント作成時の既定値を確認できない間は"
        "未登録の項目が無いとは言えない"),
    "R-ORINA-MOUNT-CONFIG-NEW": (
        "boundary",
        "登録されていない起動時マウント設定 "
        "(etc/fstab・etc/crypttab) の追加や既存の"
        "書き換えは、次回起動から実体の差し替えや"
        "root 実行の足場になる"),
    "R-ORINA-MOUNT-CONFIG-UNKNOWN": (
        "boundary",
        "起動時マウント設定を確認できない間は"
        "未登録の項目が無いとは言えない"),
    "R-ORINA-OPENSSL-CONFIG-NEW": (
        "boundary",
        "登録されていないOpenSSL設定 "
        "(etc/ssl/openssl.cnf 等) の追加や既存の"
        "書き換えは、provider / engine 経由で"
        "全プロセスへコードを読み込む足場になる"),
    "R-ORINA-OPENSSL-CONFIG-UNKNOWN": (
        "boundary",
        "OpenSSL設定を確認できない間は"
        "未登録の項目が無いとは言えない"),
    "R-ORINA-GNUPG-CONFIG-NEW": (
        "boundary",
        "登録されていないGnuPG設定 "
        "(~/.gnupg/*.conf 等) の追加や既存の"
        "書き換えは、pinentry-program 等の実行や"
        "検証結果の差し替えの足場になる"),
    "R-ORINA-GNUPG-CONFIG-UNKNOWN": (
        "boundary",
        "GnuPG設定を確認できない間は"
        "未登録の項目が無いとは言えない"),
    "R-ORINA-SSH-HOST-TRUST-NEW": (
        "boundary",
        "登録されていないSSHホスト信頼 "
        "(known_hosts 等) の追加や既存の"
        "書き換えは、@cert-authority 経由で"
        "偽ホストを警告なしに信頼する足場になる"),
    "R-ORINA-SSH-HOST-TRUST-UNKNOWN": (
        "boundary",
        "SSHホスト信頼を確認できない間は"
        "未登録の項目が無いとは言えない"),
    "R-ORINA-HTTP-CLIENT-CONFIG-NEW": (
        "boundary",
        "登録されていないHTTPクライアント設定 "
        "(~/.curlrc・~/.wgetrc・etc/wgetrc) の"
        "追加や既存の書き換えは、TLS検証を外したり"
        "通信を攻撃者経由にしたりする足場になる"),
    "R-ORINA-HTTP-CLIENT-CONFIG-UNKNOWN": (
        "boundary",
        "HTTPクライアント設定を確認できない間は"
        "未登録の項目が無いとは言えない"),
    "R-ORINA-BROWSER-EXTENSIONS-NEW": (
        "boundary",
        "登録されていないブラウザ拡張機能の追加や既存の"
        "権限拡大は、全ページの本文・入力・セッションへ"
        "触れる足場になる"),
    "R-ORINA-BROWSER-EXTENSIONS-UNKNOWN": (
        "boundary",
        "ブラウザ拡張機能を確認できない間は"
        "未登録の項目が無いとは言えない"),
    "R-ORINA-IDE-EXTENSIONS-NEW": (
        "boundary",
        "登録されていないIDE拡張機能の追加や既存の"
        "起動条件・依存の拡大は、エディタを開くたびに"
        "任意コードが動く足場になる"),
    "R-ORINA-IDE-EXTENSIONS-UNKNOWN": (
        "boundary",
        "IDE拡張機能を確認できない間は"
        "未登録の項目が無いとは言えない"),
    "R-ORINA-MCP-SERVERS-NEW": (
        "boundary",
        "登録されていないMCPサーバーの追加や既存の"
        "コマンド・接続先の書き換えは、AIツールを開く"
        "たびに任意コマンドが動く足場になる"),
    "R-ORINA-MCP-SERVERS-UNKNOWN": (
        "boundary",
        "MCPサーバー設定を確認できない間は"
        "未登録の項目が無いとは言えない"),
    "R-ORINA-AGENT-HOOKS-NEW": (
        "boundary",
        "登録されていないAIエージェントhooksの追加や"
        "既存のコマンドの書き換えは、AIツールを使う"
        "たびに任意コマンドが動く足場になる"),
    "R-ORINA-AGENT-HOOKS-UNKNOWN": (
        "boundary",
        "AIエージェントhooks設定を確認できない間は"
        "未登録の項目が無いとは言えない"),
    "R-ORINA-AGENT-PERMISSIONS-NEW": (
        "boundary",
        "登録されていないAIエージェント権限の追加や"
        "拒否・承認・サンドボックスの緩和は、承認なしに"
        "実行できる範囲を広げる足場になる"),
    "R-ORINA-AGENT-PERMISSIONS-UNKNOWN": (
        "boundary",
        "AIエージェント権限設定を確認できない間は"
        "未登録の項目が無いとは言えない"),
    "R-ORINA-AGENT-INSTRUCTIONS-NEW": (
        "boundary",
        "登録されていないAIエージェント指示・スキルの"
        "追加や既存の書き換えは、AIツールを開くたびに"
        "指示として読み込まれる足場になる"),
    "R-ORINA-AGENT-INSTRUCTIONS-UNKNOWN": (
        "boundary",
        "AIエージェント指示・スキルを確認できない間は"
        "未登録の項目が無いとは言えない"),
    "R-ORINA-DEV-AUTOEXEC-NEW": (
        "boundary",
        "登録されていない開発ツール自動実行設定の追加や"
        "既存の書き換えは、プロジェクトを開く・"
        "ディレクトリへ入るだけで任意コマンドが動く"
        "足場になる"),
    "R-ORINA-DEV-AUTOEXEC-UNKNOWN": (
        "boundary",
        "開発ツール自動実行設定を確認できない間は"
        "未登録の項目が無いとは言えない"),
    "R-ORINA-KUBECONFIG-TRUST-NEW": (
        "boundary",
        "登録されていない kubeconfig 接続先の追加や既存の"
        "書き換えは、kubectl の資格情報を別の相手へ送る・"
        "TLS 検証を切る足場になる"),
    "R-ORINA-KUBECONFIG-TRUST-UNKNOWN": (
        "boundary",
        "kubeconfig の接続先を確認できない間は"
        "未登録の項目が無いとは言えない"),
    "R-ORINA-HELM-REPOS-NEW": (
        "boundary",
        "登録されていない Helm リポジトリの追加や既存の"
        "書き換えは、チャート取得先を別の相手へ向け、"
        "TLS 検証を切る足場になる"),
    "R-ORINA-HELM-REPOS-UNKNOWN": (
        "boundary",
        "Helm リポジトリを確認できない間は"
        "未登録の項目が無いとは言えない"),
    "R-ORINA-TERRAFORM-CONFIG-NEW": (
        "boundary",
        "登録されていない Terraform CLI 設定の追加や既存の"
        "書き換えは、provider 取得先を別の相手へ向け、"
        "資格情報ヘルパーを実行する足場になる"),
    "R-ORINA-TERRAFORM-CONFIG-UNKNOWN": (
        "boundary",
        "Terraform CLI 設定を確認できない間は"
        "未登録の項目が無いとは言えない"),
    "R-ORINA-ANSIBLE-CONFIG-NEW": (
        "boundary",
        "登録されていない Ansible 設定の追加や既存の"
        "書き換えは、実行コードの置き場を別の相手へ"
        "向け、接続先確認を切る足場になる"),
    "R-ORINA-ANSIBLE-CONFIG-UNKNOWN": (
        "boundary",
        "Ansible 設定を確認できない間は"
        "未登録の項目が無いとは言えない"),
    "R-ORINA-VAGRANT-CONFIG-NEW": (
        "boundary",
        "登録されていない Vagrant 設定項目がある。"
        "グローバル Vagrantfile は全ての vagrant 実行で"
        "読み込まれ、プラグインは取得先ごと差し替え"
        "られうる"),
    "R-ORINA-VAGRANT-CONFIG-UNKNOWN": (
        "boundary",
        "Vagrant 設定を確認できず、未登録の項目が"
        "無いとは言えない"),
    "R-ORINA-PACKER-PLUGINS-NEW": (
        "boundary",
        "登録されていない Packer プラグインがある。"
        "プラグイン置き場の実行ファイルは次に packer を"
        "実行したときにそのまま起動される"),
    "R-ORINA-PACKER-PLUGINS-UNKNOWN": (
        "boundary",
        "Packer プラグインを確認できず、未登録の項目が"
        "無いとは言えない"),
    "R-ORINA-WINDOWS-REGISTRY-PERSISTENCE-UNKNOWN": (
        "boundary",
        "Windows レジストリ永続化項目を確認できない間は"
        "未登録の項目が無いとは言えない"),
    "R-ORINA-UPDATES-PENDING": (
        "boundary",
        "未適用の更新があると既知の脆弱性が残る"),
    "R-ORINA-REBOOT-REQUIRED": (
        "boundary",
        "再起動待ちの更新は再起動するまで効いていない"),
    "R-ORINA-UPDATE-UNKNOWN": (
        "boundary",
        "更新状態を確認できない間は最新とは言えない"),
    "R-ORINA-TAILNET-NEW": (
        "boundary",
        "tailnetへの新規端末参加はアカウント侵害の兆候になりうる"),
    "R-ORINA-TAILNET-GONE": (
        "boundary",
        "tailnet端末の消滅は端末喪失や不正な除名の兆候になりうる"),
    "R-ORINA-TAILNET-UNKNOWN": (
        "boundary",
        "tailnet端末を確認できない間は変化なしとは言えない"),
    "R-ORINA-TAILNET-EXPOSURE": (
        "boundary",
        "共有端末・出口ノード・サブネット経路の変化は"
        "tailnetの到達範囲を変える"),
    "R-ORINA-SECRET-PERMS": (
        "boundary",
        "秘密情報ファイルが所有者以外から読める権限だと"
        "鍵や認証情報が漏れる"),
    "R-ORINA-SECRET-UNKNOWN": (
        "boundary",
        "秘密情報ファイルの権限を確認できない間は安全とは言えない"),
    "R-ORINA-HOST-UNREACHABLE": (
        "boundary",
        "巡回対象に到達できない間はその機体の状態を確認できない"),
    "R-ORINA-BACKUP-STALE": (
        "boundary",
        "バックアップの最終成功から24時間超が記録上確定すると"
        "直近の変更を戻せない"),
    "R-ORINA-BACKUP-UNKNOWN": (
        "boundary",
        "バックアップの最終成功を確認できない間は鮮度を"
        "保てているとは言えない"),
    "R-ORINA-RESTORE-DUE-SOON": (
        "boundary",
        "復元テストの四半期期限が7日以内に来たら、期限前に"
        "実施日を決めないと期限切れになる"),
    "R-ORINA-RESTORE-OVERDUE": (
        "boundary",
        "復元テストの四半期期限を過ぎた・合格記録が無い分類は"
        "復旧できるか確かめられていない"),
    "R-ORINA-RESTORE-UNKNOWN": (
        "boundary",
        "復元テスト記録を確認できない間は期限を"
        "保てているとは言えない"),
    "R-ORINA-REVOCATION-STALE": (
        "boundary",
        "失効先インベントリの確認が90日超古いと、事故時に"
        "失効先と手順が現物と合っているか分からない"),
    "R-ORINA-REVOCATION-UNKNOWN": (
        "boundary",
        "失効先インベントリを確認できない間は、失効先を"
        "把握できているとは言えない"),
    "R-ORINA-LISTENING-UNKNOWN": (
        "boundary",
        "待ち受けポートを確認できない間は攻撃面が無いとは言えない"),
    "R-ORINA-CHECK-FAILED": (
        "boundary",
        "巡回ステップ自体が失敗した間はその範囲を確認できていない"),
    "R-ORINA-HOST-OFFLINE": (
        "allow",
        "停止中として登録された機体に到達できないのは想定内"),
    "R-ORINA-OK": (
        "allow",
        "巡回範囲に異常なし"),
}

_HOST_LABEL = re.compile(r"[a-z0-9][a-z0-9_-]{0,31}")


@dataclass(frozen=True)
class WindowsHost:
    """巡回対象の Windows 機。label は台帳へ残る分類名で、

    接続先・ユーザー名・アドレスは残さない。expected_offline は
    停止中が想定内の機体 (例: シャットダウン中の FMV) を、
    到達不能のたびに boundary にしないための明示登録。
    """

    label: str
    target: str
    known_hosts: str = ""
    proxy_command: str = ""
    identity: str = ""
    expected_offline: bool = False

    def __post_init__(self):
        if not isinstance(self.label, str) or not _HOST_LABEL.fullmatch(
                self.label):
            raise ValueError("Windows機のlabelが不正")
        if not isinstance(self.target, str) or not self.target or any(
                c in self.target for c in " \t;|&$`\n\r"):
            raise ValueError("SSH対象が不正")
        for value in (self.known_hosts, self.proxy_command,
                      self.identity):
            if not isinstance(value, str) or "\n" in value or "\r" in value:
                raise ValueError("SSH接続設定が不正")
        if not isinstance(self.expected_offline, bool):
            raise ValueError("expected_offline が不正")



@dataclass
class Finding:
    rule_id: str
    subject: str            # 対象の分類 (生の値は入れない)
    summary: str            # 人向けの一文
    proposal: str = ""      # 対処案。実行は承認後
    rollback: str = ""      # 戻し方
    count: int = 1
    task_id: str = ""
    # 原因分類だけ (生の値・出力は入れない)。同じルールでも
    # 取得失敗か既知の状態かで対処と集計が変わる所見に付ける
    cause: str = ""

    @property
    def verdict(self) -> str:
        return RULES[self.rule_id][0]


# 巡回コマンド (ss / apt / tailscale 等) の出力上限。
# capture_output は出力全体をメモリへ溜めるため、出力が膨れた
# 機体では巡回自体がメモリを食い潰す (合成で9,000,000バイトが
# 全部入ることを実測)。journalctl と同じ8MiBで切り、上限超過は
# 一部だけ読んで「異常なし」にせず確認できなかったことにする
_RUN_MAX_BYTES = 8 * 1024 * 1024


def _run(cmd, timeout=30):
    # コマンドが無い環境 (Windows の ss/apt 等) や時間切れを
    # 例外のまま上げると、呼び出し側の「確認できなかった」
    # 所見にならず汎用の確認失敗へ落ちる。終了コードへ寄せ、
    # 出力本文は残さない
    try:
        proc = subprocess.Popen(
            cmd, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            start_new_session=True)
    except OSError:
        return 127, ""
    kept = bytearray()
    overflow = threading.Event()

    def kill_group():
        try:
            if hasattr(os, "killpg"):
                os.killpg(proc.pid, signal.SIGKILL)
            else:
                proc.kill()
        except OSError:
            try:
                proc.kill()
            except OSError:
                pass

    def drain_stdout():
        try:
            while True:
                chunk = proc.stdout.read1(65536)
                if not chunk:
                    return
                room = _RUN_MAX_BYTES - len(kept)
                if room > 0:
                    kept.extend(chunk[:room])
                if len(chunk) > room:
                    overflow.set()
                    kill_group()
                    return
        except (OSError, ValueError):
            return

    def drain_stderr():
        # stderr は使わない。捨てて読み切らないとパイプ詰まりで
        # コマンドが止まり、時間切れとして誤って扱われる
        try:
            while proc.stderr.read1(65536):
                pass
        except (OSError, ValueError):
            return

    readers = [threading.Thread(target=drain_stdout, daemon=True),
               threading.Thread(target=drain_stderr, daemon=True)]
    for reader in readers:
        reader.start()
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        kill_group()
        try:
            proc.wait(timeout=5)
        except Exception:  # noqa: BLE001 回収失敗で元の失敗を消さない
            pass
        return 124, ""
    for reader in readers:
        reader.join(timeout=2)
    if overflow.is_set():
        return 125, ""
    # 出力はUTF-8として読み、壊れたバイトで巡回全体を
    # 落とさない。端末既定 (日本語Windowsのcp932等) に
    # 任せるとUTF-8出力が文字化け・復号失敗になる
    return proc.returncode, bytes(kept).decode(
        "utf-8", errors="replace")


def _parse_listening_entries(text: str) -> list:
    """ss -tuln の待ち受けを (プロトコル, アドレス) で取り出す。

    TCP だけ見ると UDP の公開待ち受け (DNS・mDNS 等) を
    見逃す。-tuln では先頭に Netid 列が付き、TCP は LISTEN、
    UDP は UNCONN で並ぶ。旧形式 (-tln、Netid 列なし) も読む。
    """
    entries = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 6 and parts[0] in ("tcp", "udp") \
                and parts[1] in ("LISTEN", "UNCONN"):
            entries.append((parts[0], parts[4]))
        elif len(parts) >= 5 and parts[0] == "LISTEN":
            entries.append(("tcp", parts[3]))
    return entries


def parse_listening(text: str) -> list:
    """ss -tuln の出力から待ち受けアドレスを取り出す。"""
    return [addr for _proto, addr in _parse_listening_entries(text)]


def is_loopback(addr: str) -> bool:
    # ss / netstat の表記は環境で揺れる: IPv6 loopback の
    # 非圧縮形、IPv4-mapped 形、ゾーン付き ([::1%lo]) を
    # 文字列一致で漏らすと loopback だけの待ち受けが公開
    # ポートとして誤報になり、正常でも沈黙できない。
    # アドレスとして解釈して判定し、解釈できない形
    # (*・0.0.0.0・[::] 等) は公開側に倒す
    host = addr.rsplit(":", 1)[0].strip("[]").split("%", 1)[0]
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    mapped = getattr(ip, "ipv4_mapped", None)
    return ip.is_loopback or (mapped is not None
                              and mapped.is_loopback)


def _parse_netstat_entries(text: str) -> list:
    """netstat -ano の待ち受けを (プロトコル, アドレス) で取る。

    TCP の LISTENING に加え、相手が *:* の UDP (待ち受け) も
    見る。相手が決まった UDP は接続済みなので数えない。
    """
    entries = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[0].upper() == "TCP" \
                and parts[3].upper() == "LISTENING":
            entries.append(("tcp", parts[1]))
        elif len(parts) >= 3 and parts[0].upper() == "UDP" \
                and parts[2] == "*:*":
            entries.append(("udp", parts[1]))
    return entries


def parse_netstat_listening(text: str) -> list:
    """Windows netstat -ano の待ち受けアドレスを取り出す。"""
    return [addr for _proto, addr in _parse_netstat_entries(text)]


def _listening_output_recognized(text: str, windows: bool) -> bool:
    """ss / netstat の出力として読めた形か。

    終了コード0でも空・読めない出力 (別コマンドへの差し替え、
    出力の切り捨て等) を「待ち受け0件」と同じ空へ寄せると、
    測れていないのに異常なしで沈黙する。待ち受けが本当に
    0件でも見出し行は出るため、見出し か 接続行のどちらかが
    読めた場合だけ確認できたことにする。
    """
    for line in text.splitlines():
        parts = line.split()
        if not parts:
            continue
        if windows:
            # 見出しはロケールで訳されても末尾の PID は残る。
            # 接続行は LISTENING 以外の状態でも出力が読めた証拠
            if parts[-1].upper() == "PID" or (
                    len(parts) >= 3
                    and parts[0].upper() in ("TCP", "UDP")):
                return True
        elif parts[:2] in (["State", "Recv-Q"],
                           ["Netid", "State"]) or (
                len(parts) >= 5 and parts[0] == "LISTEN") or (
                len(parts) >= 6 and parts[0] in ("tcp", "udp")):
            return True
    return False


def check_listening(run=_run, platform_name=None) -> list:
    # Windows単体には ss が無く、毎回「確認できなかった」所見に
    # なって正常でも沈黙できない。netstat で同じ読み取りをする
    windows = (os.name if platform_name is None
               else platform_name) == "nt"
    cmd = ["netstat", "-ano"] if windows \
        else ["ss", "-tuln"]
    code, out = run(cmd)
    if code != 0 or not _listening_output_recognized(out, windows):
        # 取得失敗や読めない出力を「公開ポートなし」と同じ空へ
        # 寄せると、測れていないのに異常なしに見える
        return [Finding(
            rule_id="R-ORINA-LISTENING-UNKNOWN",
            subject="local:listening",
            summary="待ち受けポートを確認できなかった",
            proposal=("netstat -ano" if windows
                      else "ss -tuln") + " が通る状態か手元で確かめる",
            rollback="確認だけなので戻しは不要")]
    parse = (_parse_netstat_entries if windows
             else _parse_listening_entries)
    public = [(proto, a) for proto, a in parse(out)
              if not is_loopback(a)]
    if not public:
        return []
    ports = sorted({f"{a.rsplit(':', 1)[-1]}/{proto}"
                    for proto, a in public})
    return [Finding(
        rule_id="R-ORINA-PUBLIC-PORT",
        subject="local:listening",
        summary=f"loopback以外で待ち受けるポートが{len(public)}件ある",
        proposal="待ち受けを loopback か tailnet 限定へ絞る。"
                 f"対象ポート: {', '.join(ports)}",
        rollback="設定を戻してサービスを再起動する",
        count=len(public))]


# sshd_config は Windows のメモ帳等で保存されると先頭に BOM が
# 付くことがある。行頭の BOM を除かないと先頭行の設定や Match を
# 読み落とし、無効化済みでも誤報になる。各パーサーで除く


def _sshd_unquote(token: str) -> str:
    """sshd_config の引数を囲む二重引用符を外す。

    sshd は引数を二重引用符で囲めるため、"no" を無効化として
    読めないと無効化済みでも誤報になる。
    """
    if len(token) >= 2 and token[0] == '"' and token[-1] == '"':
        return token[1:-1]
    return token


def _sshd_value_tokens(value: str):
    """行末コメント (# 以降) を除いた値のトークン。

    AuthenticationMethods publickey # password のように
    コメント内の語を代替案として読むと、鍵必須に絞った
    機体でも誤報になる。Match all # ... も条件付きと
    誤読しないよう、# で始まるトークン以降を切り捨てる。
    """
    tokens = []
    for token in value.split():
        if token.startswith("#"):
            break
        tokens.append(_sshd_unquote(token))
    return tokens


def _match_block_kind(stripped: str):
    """Match 行なら "all" / "match"、そうでなければ None。

    Match all は条件なしで全接続に効くため、条件付きの
    Match とは分けて全体設定への上書きとして扱う。
    """
    match = re.match(r"(?i)Match(?:\s*=\s*|\s+)(.+)$", stripped)
    if match:
        # 判定条件名は大文字小文字を問わない。Match ALL を
        # 条件付きと誤読すると、無効化済みでも誤報になる
        tokens = [t.lower()
                  for t in _sshd_value_tokens(match.group(1))]
        return "all" if tokens == ["all"] else "match"
    return "match" if re.match(r"(?i)Match(?:\s|=|$)",
                               stripped) else None


def parse_sshd_password_auth(config_text: str):
    """sshd_config から PasswordAuthentication の実効値を読む。

    sshd は最初に得た値を使い、後続の同じ設定は無視する。
    区切りは空白でも = でもよい。条件付き Match 配下は
    全体設定ではないが、Match all 配下は全接続で全体設定を
    上書きするため実効値として優先する。
    明示が無ければ None (既定は有効)。
    """
    global_value = None
    all_value = None
    block = None
    block_seen = False
    for line in config_text.splitlines():
        stripped = line.strip().lstrip("\ufeff")
        if not stripped or stripped.startswith("#"):
            continue
        kind = _match_block_kind(stripped)
        if kind:
            block = kind
            block_seen = False
            continue
        match = re.match(
            r"(?i)PasswordAuthentication(?:\s*=\s*|\s+)(\S+)",
            stripped)
        if not match:
            continue
        if block is None:
            if global_value is None:
                global_value = _sshd_unquote(match.group(1)).lower()
        elif block == "all" and not block_seen:
            block_seen = True
            if all_value is None:
                all_value = _sshd_unquote(match.group(1)).lower()
    return all_value if all_value is not None else global_value


_SSHD_CONFIG_MISSING = object()
_SSHD_CONFIG_UNREADABLE = object()

# PasswordAuthentication を no にしても、UsePAM yes の機体では
# keyboard-interactive (旧名 ChallengeResponseAuthentication) 経由で
# PAM のパスワード認証が残る。両者は同じ設定の別名で、最初に
# 得た値が使われる
_SSHD_AUTH_KEYS = {
    "passwordauthentication": "password",
    "kbdinteractiveauthentication": "kbd",
    "challengeresponseauthentication": "kbd",
    "usepam": "usepam",
    "authenticationmethods": "authmethods",
    "permitemptypasswords": "empty",
    "hostbasedauthentication": "hostbased",
    "strictmodes": "strictmodes",
    "permitrootlogin": "rootlogin",
    "gatewayports": "gatewayports",
    "permittunnel": "permittunnel",
    "permituserenvironment": "permituserenv",
    "permituserrc": "permituserrc",
    "pubkeyacceptedalgorithms": "pubkeyalgos",
    "pubkeyacceptedkeytypes": "pubkeyalgos",
    "x11forwarding": "x11forwarding",
    "x11uselocalhost": "x11uselocalhost",
    "gssapiauthentication": "gssapi",
    "gssapikeyexchange": "gssapikeyexchange",
    "kerberosauthentication": "kerberos",
    "logingracetime": "logingrace",
    "clientaliveinterval": "clientalive",
    "tcpkeepalive": "tcpkeepalive",
    "allowtcpforwarding": "tcpforwarding",
    "allowagentforwarding": "agentforwarding",
    "allowstreamlocalforwarding": "streamlocalforwarding",
    "ignorerhosts": "ignorerhosts",
    "hostbasedusesnamefrompacketonly": "hostbasedpacketname",
    "maxauthtries": "maxauthtries",
    "maxsessions": "maxsessions",
    "clientalivecountmax": "clientalivecount",
    "printlastlog": "printlastlog",
    "permittty": "permittty",
    "streamlocalbindmask": "streamlocalbindmask",
    "streamlocalbindunlink": "streamlocalbindunlink",
    "maxstartups": "maxstartups",
    "casignaturealgorithms": "casigalgos",
    "hostbasedacceptedalgorithms": "hostbasedalgos",
    "hostbasedkeytypes": "hostbasedalgos",
    "usedns": "usedns",
    "compression": "compression",
    "persourcepenalties": "persourcepenalties",
    "gssapistrictacceptorcheck": "gssapistrictacceptorcheck",
    "requiredrsasize": "requiredrsasize",
    "rekeylimit": "rekeylimit",
    "acceptenv": "acceptenv",
    "loglevel": "loglevel",
    "ciphers": "ciphers",
    "macs": "macs",
    "kexalgorithms": "kexalgorithms",
    "hostkeyalgorithms": "hostkeyalgorithms",
    "authorizedkeysfile": "authorizedkeysfile",
    "authorizedkeyscommand": "authorizedkeyscommand",
    "trustedusercakeys": "trustedusercakeys",
}


def _authmethods_password_alone(value):
    """AuthenticationMethods でパスワード単独が通る代替案の方式。

    空白区切りは代替案、コンマ区切りは同時必須である。
    publickey のみや publickey,password (鍵と両方必須) では
    パスワード単独では入れないため、パスワード認証が有効でも
    単独突破の所見にはしない。代替案が password か
    keyboard-interactive の単独のときだけその方式を返す。
    単独の any は「どれか1つの認証で通る」既定動作の明示で、
    有効なパスワード系認証があれば単独で通るため any を返す。
    """
    alone = _authmethods_password_alone_set(value)
    for method in ("any", "password", "keyboard-interactive"):
        if method in alone:
            return method
    return None


def _authmethods_password_alone_set(value):
    """単独で通る代替案の方式を全部返す。

    代替案が password と keyboard-interactive の両方ある場合、
    先頭だけ見ると有効なのが後ろの方式だけの機体を見逃す。
    """
    if value.split() == ["any"]:
        return {"any"}
    alone = set()
    for alternative in value.split():
        methods = [m.split(":", 1)[0]
                   for m in alternative.lower().split(",")]
        if methods in (["password"], ["keyboard-interactive"]):
            alone.add(methods[0])
    return alone


def _match_blocks_effective(blocks):
    """Match ブロック単位で有効化と単独代替案を突き合わせる。

    同じブロックで有効化と絞り込み (AuthenticationMethods
    publickey 等) が重なれば、その接続ではパスワード単独では
    通らない。単独代替案とその方式の無効化が同じブロックに
    ある場合も同じ。ブロックをまたいだ組み合わせは条件が
    重なる可能性があるため、従来どおり可能として扱う。
    """
    match_password = False
    match_kbd = False
    alone = set()
    for block in blocks or []:
        block_alone = None
        if "authmethods" in block:
            block_alone = _authmethods_password_alone_set(
                block["authmethods"])
        if block.get("password") == "yes" and (
                block_alone is None or block_alone
                & {"password", "any"}):
            match_password = True
        if block.get("kbd") == "yes" and (
                block_alone is None or block_alone
                & {"keyboard-interactive", "any"}):
            match_kbd = True
        for method in block_alone or set():
            if method == "any":
                if block.get("password") != "no" \
                        and block.get("kbd") != "no":
                    alone.add("any")
                elif block.get("password") != "no":
                    alone.add("password")
                elif block.get("kbd") != "no":
                    alone.add("keyboard-interactive")
            elif method == "password" \
                    and block.get("password") != "no":
                alone.add(method)
            elif method == "keyboard-interactive" \
                    and block.get("kbd") != "no":
                alone.add(method)
    return match_password, match_kbd, alone


def _read_sshd_config_text(path):
    if not os.path.exists(path):
        return None
    # 設定先が FIFO・デバイスへ差し替わっていると素の open は
    # 書き手待ちで止まり巡回が戻らない (合成で実測: 5秒で
    # 戻らない)。止まらない開き方で開き、開いた実体が通常
    # ファイルか確かめてから読む。通常ファイルでなければ
    # OSError となり、呼び出し側で「確認できない」扱いになる
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) \
        | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(path, flags)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError("SSH設定が通常ファイルでない")
    except BaseException:
        os.close(fd)
        raise
    with os.fdopen(fd, encoding="utf-8", errors="replace") as f:
        return f.read()


def _sshd_auth_settings_in_file(path, read, glob_fn, seen, depth,
                                settings, conditional=False,
                                conditional_block=None):
    """Include を出現順にたどり、認証設定の最初の値を集める。

    Include 先で先に設定されていればそちらが優先されるため、
    本体だけ読むと有効なパスワード認証を見逃したり、無効化
    済みを有効と誤判定したりする。相対パターンは設定ファイル
    のあるディレクトリ基準で展開する。Match 配下は全体設定
    ではないが、条件に合う接続では全体設定を上書きするため、
    Match 配下で有効化された認証は別に記録する (条件の相手は
    記録しない)。同じ Match ブロック内では最初の値が使われる。
    """
    if depth > 8 or path in seen:
        return settings
    seen = seen | {path}
    try:
        text = read(path)
    except FileNotFoundError:
        text = None
    except OSError:
        # sshd_config は所有者だけ読める権限のことがあり、
        # 巡回ユーザーが読めないと例外で汎用の確認失敗へ
        # 落ちていた。読めない間は無効とは言えないため、
        # 確認できなかったこととして呼び出し側へ返す。
        # Include 先が読めない場合も、先行設定を見落とす
        # 可能性があるため同じ扱いにする
        return _SSHD_CONFIG_UNREADABLE
    if text is None:
        # 本体が無い場合と設定が無い場合を呼び出し側で分ける
        return _SSHD_CONFIG_MISSING if depth == 0 else settings
    in_match = conditional
    block_seen = set()
    current_block = conditional_block
    if in_match == "match" and current_block is None:
        current_block = {}
        settings.setdefault("match_blocks", []).append(
            current_block)
    for line in text.splitlines():
        stripped = line.strip().lstrip("\ufeff")
        if not stripped or stripped.startswith("#"):
            continue
        kind = _match_block_kind(stripped)
        if kind:
            in_match = kind
            block_seen = set()
            if kind == "match":
                # 同じブロック内の有効化と絞り込み・無効化を
                # 突き合わせるため、ブロック単位でも記録する
                # (条件の相手は記録しない)
                current_block = {}
                settings.setdefault("match_blocks", []).append(
                    current_block)
            else:
                current_block = None
            continue
        match = re.match(
            r"(?i)(PasswordAuthentication|KbdInteractiveAuthentication"
            r"|ChallengeResponseAuthentication|UsePAM"
            r"|AuthenticationMethods|PermitEmptyPasswords"
            r"|HostbasedAuthentication|StrictModes|PermitRootLogin"
            r"|GatewayPorts|PermitTunnel|PermitUserEnvironment"
            r"|PermitUserRC"
            r"|PubkeyAcceptedAlgorithms|PubkeyAcceptedKeyTypes"
            r"|X11Forwarding|X11UseLocalhost|GSSAPIAuthentication"
            r"|GSSAPIKeyExchange"
            r"|KerberosAuthentication|LogLevel|LoginGraceTime"
            r"|ClientAliveInterval|TCPKeepAlive"
            r"|AllowTcpForwarding|AllowAgentForwarding"
            r"|AllowStreamLocalForwarding|IgnoreRhosts"
            r"|HostbasedUsesNameFromPacketOnly|MaxAuthTries|MaxSessions"
            r"|ClientAliveCountMax|PrintLastLog|PermitTTY"
            r"|StreamLocalBindMask|StreamLocalBindUnlink"
            r"|MaxStartups|CASignatureAlgorithms|UseDNS|Compression"
            r"|PerSourcePenalties|GSSAPIStrictAcceptorCheck"
            r"|RequiredRSASize|RekeyLimit|AcceptEnv"
            r"|HostbasedAcceptedAlgorithms|HostbasedKeyTypes"
            r"|Ciphers|MACs|KexAlgorithms|HostKeyAlgorithms"
            r"|AuthorizedKeysFile|AuthorizedKeysCommand"
            r"|TrustedUserCAKeys)"
            r"(?:\s*=\s*|\s+)(\S.*)$", stripped)
        if match:
            key = _SSHD_AUTH_KEYS[match.group(1).lower()]
            if key == "authorizedkeysfile":
                # 置き場は空白区切りで複数並び、パスは大文字
                # 小文字を区別するため小文字化しない
                value = " ".join(_sshd_value_tokens(match.group(2)))
            elif key in ("authmethods", "acceptenv"):
                # 代替案・変数名パターンは空白区切りで並ぶため
                # 行末まで読む
                value = " ".join(
                    _sshd_value_tokens(match.group(2))).lower()
            else:
                value = _sshd_unquote(match.group(2).split()[0]).lower()
            if key == "acceptenv":
                # AcceptEnv は複数行のパターンが積み上がり、
                # 後続の安全な行では打ち消されない。全体・
                # Match 配下を問わず危険なパターンがあれば
                # その接続で効くため記録する
                if _acceptenv_dangerous(value):
                    settings["acceptenv_danger"] = "yes"
            elif in_match:
                if key not in block_seen:
                    block_seen.add(key)
                    if in_match == "match" \
                            and current_block is not None \
                            and key not in current_block \
                            and f"all_{key}" not in settings:
                        # 先行する Match all の値がある場合、
                        # 後続の条件付き設定は効かない
                        current_block[key] = value
                    if in_match == "all":
                        # Match all は全接続で全体設定を
                        # 上書きする実効値
                        settings.setdefault(f"all_{key}", value)
                    elif value == "yes" \
                            and key in ("password", "kbd") \
                            and f"all_{key}" not in settings:
                        # 先行する Match all の値がある場合、
                        # 後続の条件付き有効化は効かない
                        settings.setdefault(f"match_{key}", "yes")
                    elif key == "authmethods" \
                            and "all_authmethods" not in settings:
                        alone = \
                            _authmethods_password_alone_set(value)
                        if alone:
                            # Match ブロックごとに単独代替案の
                            # 方式が違う場合、先頭だけ残すと
                            # 有効な方式のブロックを見逃す
                            settings.setdefault(
                                "match_authmethods_alone",
                                set()).update(alone)
            else:
                settings.setdefault(key, value)
            continue
        include = re.match(r"(?i)Include(?:\s*=\s*|\s+)(.+)$",
                           stripped)
        if include:
            base = os.path.dirname(path)
            for pattern in _sshd_value_tokens(include.group(1)):
                pattern = pattern.strip("\"'")
                if not os.path.isabs(pattern):
                    pattern = os.path.join(base, pattern)
                for included in sorted(glob_fn(pattern)):
                    got = _sshd_auth_settings_in_file(
                        included, read, glob_fn, seen, depth + 1,
                        settings, conditional=in_match,
                        conditional_block=current_block)
                    if got is _SSHD_CONFIG_UNREADABLE:
                        return got
    return settings


def _sshd_setting_is(settings, key, target) -> bool:
    """認証設定が実効か Match 配下で target か。

    Match all の値は全体設定を上書きし、条件付き Match の
    値はその接続で上書きする (条件の相手は記録しない)。
    """
    effective = settings.get(f"all_{key}", settings.get(key))
    if effective == target:
        return True
    return any(block.get(key) == target
               for block in settings.get("match_blocks") or [])


def _sshd_setting_yes(settings, key) -> bool:
    return _sshd_setting_is(settings, key, "yes")


def _sshd_setting_match(settings, key, predicate) -> bool:
    """認証設定の実効値か Match 配下の値が predicate を満たすか。"""
    effective = settings.get(f"all_{key}", settings.get(key))
    if effective is not None and predicate(effective):
        return True
    return any(block.get(key) is not None
               and predicate(block[key])
               for block in settings.get("match_blocks") or [])


def _empty_passwords_yes(settings) -> bool:
    """PermitEmptyPasswords が実効か Match 配下で有効か。

    パスワード認証を no にしても、空パスワードのアカウントは
    資格情報なしの none 認証で成功しうるため、パスワード認証
    の所見が無い機体でも単独で所見にする。
    """
    return _sshd_setting_yes(settings, "empty")


def _hostbased_yes(settings) -> bool:
    """HostbasedAuthentication が実効か Match 配下で有効か。

    パスワード認証を no にしても、接続元ホストの信頼だけで
    成功する経路が残るため、パスワード認証の所見が無い
    機体でも単独で所見にする (既定は no)。
    """
    return _sshd_setting_yes(settings, "hostbased")


def _strictmodes_no(settings) -> bool:
    """StrictModes が実効か Match 配下で無効か。

    無効だとホーム・.ssh・authorized_keys が所有者以外から
    書き換え可能でも鍵認証が通り、置き換えられた鍵で
    成功しうる。パスワード認証の所見が無い機体でも単独で
    所見にする (既定は yes)。
    """
    return _sshd_setting_is(settings, "strictmodes", "no")


def _rootlogin_yes(settings) -> bool:
    """PermitRootLogin が実効か Match 配下で yes か。

    yes だと root へ直接ログインでき、パスワード認証と
    重なれば root パスワードの総当たりがそのまま管理者
    権限への入口になる。prohibit-password (既定)・
    forced-commands-only・no では沈黙する。
    """
    return _sshd_setting_yes(settings, "rootlogin")


def _gatewayports_open(settings) -> bool:
    """GatewayPorts が実効か Match 配下で公開側か。

    yes・clientspecified だと、SSHで入った利用者がリモート
    転送の待ち受けを loopback 以外へ開け、内部向けの
    サービスを外部へさらせる。既定は no。
    """
    return (_sshd_setting_is(settings, "gatewayports", "yes")
            or _sshd_setting_is(
                settings, "gatewayports", "clientspecified"))


def _permittunnel_open(settings) -> bool:
    """PermitTunnel が実効か Match 配下で有効か。

    yes・ethernet・point-to-point だと、SSHで入った利用者が
    tun/tap デバイスでVPNのように内部ネットワークへ
    到達できる。既定は no。
    """
    return any(_sshd_setting_is(settings, "permittunnel", v)
               for v in ("yes", "ethernet", "point-to-point"))


def _permituserenv_open(settings) -> bool:
    """PermitUserEnvironment が実効か Match 配下で有効か。

    yes のほか変数名パターン (例 LD_*) でも、~/.ssh/environment
    や authorized_keys の environment= で環境変数を差し込め、
    LD_PRELOAD 等でログイン時の実行へ影響しうる。既定は no。
    """
    effective = settings.get("all_permituserenv",
                             settings.get("permituserenv"))
    if effective not in (None, "no"):
        return True
    return any(block.get("permituserenv") not in (None, "no")
               for block in settings.get("match_blocks") or [])


_WEAK_PUBKEY_ALGOS = {"ssh-rsa", "ssh-dss"}


def _pubkey_algos_weak(value) -> bool:
    """PubkeyAcceptedAlgorithms の値が弱い方式を含むか。

    ssh-rsa は SHA-1 署名、ssh-dss は DSA で、どちらも
    既定では無効。コンマ区切りで並び、先頭の + (追加)・
    ^ (先頭追加) でも有効になる。- (除外) のときだけ
    有効化ではない。rsa-sha2-256/512 は別方式で対象外。
    """
    if not value:
        return False
    if value.startswith("-"):
        return False
    tokens = value.lstrip("+^").split(",")
    return bool(_WEAK_PUBKEY_ALGOS & set(tokens))


def _weak_pubkey_algos(settings) -> bool:
    """弱い公開鍵方式が実効か Match 配下で有効か。"""
    effective = settings.get("all_pubkeyalgos",
                             settings.get("pubkeyalgos"))
    if _pubkey_algos_weak(effective):
        return True
    return any(_pubkey_algos_weak(block.get("pubkeyalgos"))
               for block in settings.get("match_blocks") or [])


def _weak_pubkey_algos_finding(subject, host_name, proposal):
    return [Finding(
        rule_id="R-ORINA-SSH-PASSWORD",
        subject=subject,
        summary=f"{host_name}のSSHは PubkeyAcceptedAlgorithms で"
                "弱い公開鍵方式 (ssh-rsa の SHA-1 署名・ssh-dss) が"
                "有効で、偽造しやすい署名でも鍵認証が通りうる",
        proposal=proposal,
        rollback="変えた行を元に戻して再読み込みする")]


def _x11forwarding_yes(settings) -> bool:
    """X11Forwarding が実効か Match 配下で有効か。

    有効だと接続先の利用者が手元のXサーバーへ到達でき、
    キー入力の盗聴や画面操作につながりうる。既定は no。
    """
    return _sshd_setting_yes(settings, "x11forwarding")


def _x11forwarding_finding(subject, host_name, proposal):
    return [Finding(
        rule_id="R-ORINA-SSH-PASSWORD",
        subject=subject,
        summary=f"{host_name}のSSHは X11Forwarding が有効で、"
                "接続先から手元のXサーバーへ到達でき、"
                "キー入力の盗聴や画面操作につながりうる",
        proposal=proposal,
        rollback="変えた行を元に戻して再読み込みする")]


def _x11uselocalhost_no(settings) -> bool:
    """X11転送が有効で X11UseLocalhost が無効か。

    no だと X11 転送の待ち受けが loopback ではなく全
    インターフェースに開き、他の機体からも X11 表示へ
    到達できる。転送自体が無効なら待ち受けは開かないため、
    X11Forwarding が有効なときだけ所見にする (既定は yes)。
    """
    return _x11forwarding_yes(settings) and \
        _sshd_setting_is(settings, "x11uselocalhost", "no")


def _x11uselocalhost_finding(subject, host_name, proposal):
    return [Finding(
        rule_id="R-ORINA-SSH-PASSWORD",
        subject=subject,
        summary=f"{host_name}のSSHは X11UseLocalhost が無効で、"
                "X11転送の待ち受けが全インターフェースに開き、"
                "他の機体からもX11表示へ到達できる",
        proposal=proposal,
        rollback="変えた行を元に戻して再読み込みする")]


def _gssapi_yes(settings) -> bool:
    """GSSAPIAuthentication が実効か Match 配下で有効か。

    有効だと Kerberos チケットを持つ接続元が、利用者本人の
    鍵・パスワードなしで成功しうる。パスワード認証を no に
    してもこの経路が残るため単独で所見にする (既定は no)。
    """
    return _sshd_setting_yes(settings, "gssapi")


def _gssapi_finding(subject, host_name, proposal):
    return [Finding(
        rule_id="R-ORINA-SSH-PASSWORD",
        subject=subject,
        summary=f"{host_name}のSSHは GSSAPIAuthentication が"
                "有効で、Kerberos チケットを持つ接続元からは"
                "利用者本人の鍵・パスワードなしで成功しうる",
        proposal=proposal,
        rollback="変えた行を元に戻して再読み込みする")]


def _gssapikeyexchange_yes(settings) -> bool:
    """GSSAPIKeyExchange が全体設定で有効か。

    有効だと鍵交換の段階で GSSAPI 認証が通り、Kerberos
    チケットを持つ接続元が利用者本人の鍵・パスワードなしで
    成功しうる。GSSAPIAuthentication を no にしてもこの経路
    が残るため単独で所見にする。GSSAPIKeyExchange は Match
    配下では使えない指令のため全体設定だけを見る (既定 no)。
    """
    return settings.get("gssapikeyexchange") == "yes"


def _gssapikeyexchange_finding(subject, host_name, proposal):
    return [Finding(
        rule_id="R-ORINA-SSH-PASSWORD",
        subject=subject,
        summary=f"{host_name}のSSHは GSSAPIKeyExchange が"
                "有効で、Kerberos チケットを持つ接続元からは"
                "鍵交換の段階で認証が通り、利用者本人の鍵・"
                "パスワードなしで成功しうる",
        proposal=proposal,
        rollback="変えた行を元に戻して再読み込みする")]


def _kerberos_yes(settings) -> bool:
    """KerberosAuthentication が実効か Match 配下で有効か。

    有効だと Kerberos パスワードや .k5login のチケットで、
    利用者本人の鍵・ローカルパスワードなしで成功しうる。
    パスワード認証を no にしてもこの経路が残るため単独で
    所見にする (既定は no)。
    """
    return _sshd_setting_yes(settings, "kerberos")


def _kerberos_finding(subject, host_name, proposal):
    return [Finding(
        rule_id="R-ORINA-SSH-PASSWORD",
        subject=subject,
        summary=f"{host_name}のSSHは KerberosAuthentication が"
                "有効で、Kerberos の資格情報を持つ接続元からは"
                "利用者本人の鍵・ローカルパスワードなしで"
                "成功しうる",
        proposal=proposal,
        rollback="変えた行を元に戻して再読み込みする")]


def _logingrace_zero(settings) -> bool:
    """LoginGraceTime が 0 (無制限) か Match 配下で 0 か。

    0 だと認証が終わらない接続を無期限に保持でき、未認証の
    接続を積み上げて正規の接続を締め出す足場になる。
    パスワード認証の所見が無い機体でも単独で所見にする
    (既定は 120 秒)。
    """
    return any(_sshd_setting_is(settings, "logingrace", v)
               for v in ("0", "0s"))


def _logingrace_finding(subject, host_name, proposal):
    return [Finding(
        rule_id="R-ORINA-SSH-PASSWORD",
        subject=subject,
        summary=f"{host_name}のSSHは LoginGraceTime が 0 "
                "(無制限) で、認証が終わらない接続を無期限に"
                "保持でき、未認証の接続を積み上げて正規の"
                "接続を締め出す足場になる",
        proposal=proposal,
        rollback="変えた行を元に戻して再読み込みする")]


def _clientalive_zero(settings) -> bool:
    """ClientAliveInterval が 0 か Match 配下で 0 か。

    0 だと無通信の接続へ生存確認を送らず、放置・乗っ取られた
    セッションが無期限に残る。パスワード認証の所見が無い
    機体でも単独で所見にする。既定も 0 だが、明示された
    0 だけを拾い、設定が無い機体では沈黙する。
    """
    return any(_sshd_setting_is(settings, "clientalive", v)
               for v in ("0", "0s"))


def _clientalive_finding(subject, host_name, proposal):
    return [Finding(
        rule_id="R-ORINA-SSH-PASSWORD",
        subject=subject,
        summary=f"{host_name}のSSHは ClientAliveInterval が 0 "
                "で、無通信のセッションへ生存確認を送らず"
                "放置・乗っ取られたセッションが無期限に残る",
        proposal=proposal,
        rollback="変えた行を元に戻して再読み込みする")]


def _tcpkeepalive_yes(settings) -> bool:
    """TCPKeepAlive が有効か Match 配下で有効か。

    TCP の keepalive は暗号化されておらず偽造できるため、
    接続が切れた後もセッションが残っているように見せかけ
    られる。生存確認は暗号化された ClientAliveInterval で
    行うべきで、パスワード認証の所見が無い機体でも単独で
    所見にする。既定は yes だが、明示された yes だけを
    拾い、設定が無い機体では沈黙する。
    """
    return _sshd_setting_yes(settings, "tcpkeepalive")


def _tcpkeepalive_finding(subject, host_name, proposal):
    return [Finding(
        rule_id="R-ORINA-SSH-PASSWORD",
        subject=subject,
        summary=f"{host_name}のSSHは TCPKeepAlive が有効で、"
                "偽造できる TCP の生存確認に頼るため接続が"
                "切れた後もセッションが残っているように"
                "見せかけられる",
        proposal=proposal,
        rollback="変えた行を元に戻して再読み込みする")]


def _tcpforwarding_open(settings) -> bool:
    """AllowTcpForwarding が有効か Match 配下で有効か。

    有効だと SSH で入った利用者がポート転送で内部向け
    サービスへ到達したり、内部サービスを外部へさらしたり
    できる。パスワード認証の所見が無い機体でも単独で
    所見にする。既定は yes だが、明示された有効値だけを
    拾い、設定が無い機体では沈黙する。
    """
    return any(_sshd_setting_is(settings, "tcpforwarding", v)
               for v in ("yes", "all", "local", "remote"))


def _tcpforwarding_finding(subject, host_name, proposal):
    return [Finding(
        rule_id="R-ORINA-SSH-PASSWORD",
        subject=subject,
        summary=f"{host_name}のSSHは AllowTcpForwarding が"
                "有効で、SSHで入った利用者がポート転送で"
                "内部向けサービスへ到達したり内部サービスを"
                "外部へさらしたりできる",
        proposal=proposal,
        rollback="変えた行を元に戻して再読み込みする")]


def _agentforwarding_yes(settings) -> bool:
    """AllowAgentForwarding が有効か Match 配下で有効か。

    有効だと接続先の利用者や侵害された接続先が、手元の
    ssh-agent へ署名を要求でき、利用者本人の鍵で他の
    機体へなりすまして成功しうる。パスワード認証の
    所見が無い機体でも単独で所見にする。既定は yes だが、
    明示された yes だけを拾い、設定が無い機体では沈黙する。
    """
    return _sshd_setting_yes(settings, "agentforwarding")


def _agentforwarding_finding(subject, host_name, proposal):
    return [Finding(
        rule_id="R-ORINA-SSH-PASSWORD",
        subject=subject,
        summary=f"{host_name}のSSHは AllowAgentForwarding が"
                "有効で、接続先から手元の ssh-agent へ署名を"
                "要求でき、利用者本人の鍵で他の機体へ"
                "なりすまして成功しうる",
        proposal=proposal,
        rollback="変えた行を元に戻して再読み込みする")]


def _permituserrc_yes(settings) -> bool:
    """PermitUserRC が有効か Match 配下で有効か。

    有効だとログインのたびに ~/.ssh/rc が利用者の権限で
    実行されるため、authorized_keys の command= で絞った
    制限付き鍵でも rc 経由で任意のコマンドを実行できる。
    パスワード認証の所見が無い機体でも単独で所見にする。
    既定は yes だが、明示された yes だけを拾い、設定が
    無い機体では沈黙する。
    """
    return _sshd_setting_yes(settings, "permituserrc")


def _permituserrc_finding(subject, host_name, proposal):
    return [Finding(
        rule_id="R-ORINA-SSH-PASSWORD",
        subject=subject,
        summary=f"{host_name}のSSHは PermitUserRC が有効で、"
                "ログインのたびに ~/.ssh/rc が実行されるため、"
                "制限付き鍵でも rc 経由で任意のコマンドを"
                "実行できる",
        proposal=proposal,
        rollback="変えた行を元に戻して再読み込みする")]


def _streamlocalforwarding_open(settings) -> bool:
    """AllowStreamLocalForwarding が有効か Match 配下で有効か。

    有効だと SSH で入った利用者が Unix ドメインソケットへ
    転送でき、ソケット経由でしか触れないはずの内部
    サービス (コンテナ管理ソケット等) へ到達したり、
    内部ソケットを外部へさらしたりできる。パスワード
    認証の所見が無い機体でも単独で所見にする。既定は
    yes だが、明示された有効値だけを拾い、設定が無い
    機体では沈黙する。
    """
    return any(_sshd_setting_is(
                   settings, "streamlocalforwarding", v)
               for v in ("yes", "all", "local", "remote"))


def _streamlocalforwarding_finding(subject, host_name, proposal):
    return [Finding(
        rule_id="R-ORINA-SSH-PASSWORD",
        subject=subject,
        summary=f"{host_name}のSSHは "
                "AllowStreamLocalForwarding が有効で、SSHで"
                "入った利用者が Unix ドメインソケットへ転送"
                "でき、内部向けサービスへ到達したり内部"
                "ソケットを外部へさらしたりできる",
        proposal=proposal,
        rollback="変えた行を元に戻して再読み込みする")]


def _ignorerhosts_no(settings) -> bool:
    """IgnoreRhosts が実効か Match 配下で無効か。

    no だと .rhosts・.shosts の信頼指定が hostbased 認証で
    使われ、接続元ホストの信頼だけで利用者本人の鍵・
    パスワードなしで成功しうる。パスワード認証の所見が
    無い機体でも単独で所見にする (既定は yes)。
    """
    return _sshd_setting_is(settings, "ignorerhosts", "no")


def _ignorerhosts_finding(subject, host_name, proposal):
    return [Finding(
        rule_id="R-ORINA-SSH-PASSWORD",
        subject=subject,
        summary=f"{host_name}のSSHは IgnoreRhosts が無効で、"
                ".rhosts・.shosts の信頼指定が使われ、接続元"
                "ホストの信頼だけで利用者本人の鍵・"
                "パスワードなしで成功しうる",
        proposal=proposal,
        rollback="変えた行を元に戻して再読み込みする")]


def _hostbasedpacketname_yes(settings) -> bool:
    """HostbasedUsesNameFromPacketOnly が実効か Match 配下で有効か。

    yes だと hostbased 認証の信頼判定で接続元の名前を
    逆引きで確かめず、接続元が申告した名前だけで
    .shosts・.rhosts・hosts.equiv と照合するため、信頼済み
    ホスト名を名乗るだけで成功しうる。パスワード認証の
    所見が無い機体でも単独で所見にする (既定は no)。
    """
    return _sshd_setting_yes(settings, "hostbasedpacketname")


def _hostbasedpacketname_finding(subject, host_name, proposal):
    return [Finding(
        rule_id="R-ORINA-SSH-PASSWORD",
        subject=subject,
        summary=f"{host_name}のSSHは "
                "HostbasedUsesNameFromPacketOnly が有効で、"
                "hostbased 認証の信頼判定が接続元の申告した"
                "名前だけで行われ、信頼済みホスト名を"
                "名乗るだけで成功しうる",
        proposal=proposal,
        rollback="変えた行を元に戻して再読み込みする")]


def _maxauthtries_high_value(value) -> bool:
    try:
        return int(value) > 6
    except (TypeError, ValueError):
        return False


def _maxauthtries_high(settings) -> bool:
    """MaxAuthTries が既定の 6 を超えるか Match 配下で超えるか。

    1接続あたりの認証試行回数が増えるほど、パスワードや
    keyboard-interactive の総当たりを少ない接続で多く
    試せる。パスワード認証の所見が無い機体でも、他の認証
    方式の試行上限として単独で所見にする (既定は 6)。
    """
    return _sshd_setting_match(
        settings, "maxauthtries", _maxauthtries_high_value)


def _maxauthtries_finding(subject, host_name, proposal):
    return [Finding(
        rule_id="R-ORINA-SSH-PASSWORD",
        subject=subject,
        summary=f"{host_name}のSSHは MaxAuthTries が既定の "
                "6 を超え、1接続で多くの認証試行を許すため、"
                "総当たりを少ない接続で多く試せる",
        proposal=proposal,
        rollback="変えた行を元に戻して再読み込みする")]


def _maxsessions_high_value(value) -> bool:
    try:
        return int(value) > 10
    except (TypeError, ValueError):
        return False


def _maxsessions_high(settings) -> bool:
    """MaxSessions が既定の 10 を超えるか Match 配下で超えるか。

    1接続で開けるセッション・シェル・転送チャネルが多いほど、
    認証を通った接続1本から機体の資源を多く占有でき、
    正規の利用を締め出す足場になる。パスワード認証の所見が
    無い機体でも単独で所見にする (既定は 10)。
    """
    return _sshd_setting_match(
        settings, "maxsessions", _maxsessions_high_value)


def _maxsessions_finding(subject, host_name, proposal):
    return [Finding(
        rule_id="R-ORINA-SSH-PASSWORD",
        subject=subject,
        summary=f"{host_name}のSSHは MaxSessions が既定の "
                "10 を超え、1接続で多くのセッションを開ける"
                "ため、認証を通った接続1本で資源を多く占有"
                "して正規の利用を締め出せる",
        proposal=proposal,
        rollback="変えた行を元に戻して再読み込みする")]


def _clientalivecount_high_value(value) -> bool:
    try:
        return int(value) > 3
    except (TypeError, ValueError):
        return False


def _clientalivecount_high(settings) -> bool:
    """ClientAliveCountMax が既定の 3 を超えるか Match 配下で超えるか。

    生存確認への無応答を何回まで許すかが大きいほど、切れた・
    放置されたセッションが長く残り、乗っ取られたセッションも
    切断されにくくなる。パスワード認証の所見が無い機体でも
    単独で所見にする (既定は 3)。
    """
    return _sshd_setting_match(
        settings, "clientalivecount",
        _clientalivecount_high_value)


def _clientalivecount_finding(subject, host_name, proposal):
    return [Finding(
        rule_id="R-ORINA-SSH-PASSWORD",
        subject=subject,
        summary=f"{host_name}のSSHは ClientAliveCountMax が "
                "既定の 3 を超え、無応答のセッションを長く"
                "残すため、放置・乗っ取られたセッションが"
                "切断されにくい",
        proposal=proposal,
        rollback="変えた行を元に戻して再読み込みする")]


def _printlastlog_no(settings) -> bool:
    """PrintLastLog が実効か Match 配下で無効か。

    no だとログイン時に前回ログイン時刻・接続元が表示されず、
    本人が身に覚えのないログインに気づく手がかりが消える。
    パスワード認証の所見が無い機体でも単独で所見にする
    (既定は yes)。
    """
    return _sshd_setting_is(settings, "printlastlog", "no")


def _printlastlog_finding(subject, host_name, proposal):
    return [Finding(
        rule_id="R-ORINA-SSH-PASSWORD",
        subject=subject,
        summary=f"{host_name}のSSHは PrintLastLog が無効で、"
                "ログイン時に前回ログインが表示されず、身に"
                "覚えのないログインに気づく手がかりが消える",
        proposal=proposal,
        rollback="変えた行を元に戻して再読み込みする")]


def _permittty_yes(settings) -> bool:
    """PermitTTY が実効か Match 配下で有効か。

    有効だと認証を通った接続が対話端末を割り当てて対話
    シェルを使えるため、自動化・制限付きのアカウントでも
    対話操作の入口が残る。パスワード認証の所見が無い
    機体でも単独で所見にする。既定は yes だが、明示された
    yes だけを拾い、設定が無い機体では沈黙する。
    """
    return _sshd_setting_yes(settings, "permittty")


def _permittty_finding(subject, host_name, proposal):
    return [Finding(
        rule_id="R-ORINA-SSH-PASSWORD",
        subject=subject,
        summary=f"{host_name}のSSHは PermitTTY が有効で、"
                "認証を通った接続が対話端末を割り当てて"
                "対話シェルを使えるため、制限付きの"
                "アカウントでも対話操作の入口が残る",
        proposal=proposal,
        rollback="変えた行を元に戻して再読み込みする")]


def _streamlocalbindmask_loose_value(value) -> bool:
    # ソケット権限は 0777 & ~mask。mask が group/other の
    # ビットを全て落としていないと、転送用ソケットを本人
    # 以外も使える (既定 0177 で 0600)
    try:
        mask = int(str(value), 8)
    except (TypeError, ValueError):
        return False
    return 0 <= mask <= 0o7777 and mask & 0o077 != 0o077


def _streamlocalbindmask_loose(settings) -> bool:
    """StreamLocalBindMask が緩いか Match 配下で緩いか。

    緩いと SSH の Unix ソケット転送で作るソケットを
    group/other も使え、同じ機体の他利用者が転送先へ
    到達できる。AllowStreamLocalForwarding の所見とは
    別に、mask だけ緩めた設定も単独で所見にする
    (既定は 0177)。
    """
    return _sshd_setting_match(
        settings, "streamlocalbindmask",
        _streamlocalbindmask_loose_value)


def _streamlocalbindmask_finding(subject, host_name, proposal):
    return [Finding(
        rule_id="R-ORINA-SSH-PASSWORD",
        subject=subject,
        summary=f"{host_name}のSSHは StreamLocalBindMask が"
                "緩く、Unixソケット転送のソケットを本人以外も"
                "使えるため、同じ機体の他利用者が転送先へ"
                "到達できる",
        proposal=proposal,
        rollback="変えた行を元に戻して再読み込みする")]


def _streamlocalbindunlink_yes(settings) -> bool:
    """StreamLocalBindUnlink が実効か Match 配下で有効か。

    有効だと Unix ソケット転送の待ち受けを作る前に既存の
    ソケットファイルを削除できるため、他利用者の転送用
    ソケットを消して同じ場所へ自分の待ち受けを置き、
    接続を横取りする足場になる。AllowStreamLocalForwarding
    の所見とは別に、削除だけ許した設定も単独で所見にする
    (既定は no)。
    """
    return _sshd_setting_yes(settings, "streamlocalbindunlink")


def _streamlocalbindunlink_finding(subject, host_name, proposal):
    return [Finding(
        rule_id="R-ORINA-SSH-PASSWORD",
        subject=subject,
        summary=f"{host_name}のSSHは StreamLocalBindUnlink が"
                "有効で、Unixソケット転送の既存ソケットを"
                "削除して待ち受けを置き換えられるため、"
                "他利用者の転送接続を横取りできる",
        proposal=proposal,
        rollback="変えた行を元に戻して再読み込みする")]


def _maxstartups_loose_value(value) -> bool:
    # start:rate:full の形だけを見る。開始値が既定の 10 を
    # 超えると無作為な接続破棄の開始が遅れ、上限が既定の
    # 100 を超えると未認証接続をそれだけ多く抱えられる
    try:
        parts = [int(part) for part in str(value).split(":")]
    except (TypeError, ValueError):
        return False
    if len(parts) != 3:
        return False
    start, _rate, full = parts
    return start > 10 or full > 100


def _maxstartups_loose(settings) -> bool:
    """MaxStartups が既定 10:30:100 より緩いか。

    未認証接続の上限が緩いほど、認証を終えない接続を多く
    積み上げて正規接続を締め出す足場になる。MaxStartups は
    Match 配下では使えない指令のため全体設定だけを見る
    (Match 配下の値は sshd が受け付けない)。
    """
    return _maxstartups_loose_value(settings.get("maxstartups"))


def _maxstartups_finding(subject, host_name, proposal):
    return [Finding(
        rule_id="R-ORINA-SSH-PASSWORD",
        subject=subject,
        summary=f"{host_name}のSSHは MaxStartups が既定の "
                "10:30:100 より緩く、認証を終えない接続を多く"
                "抱えられるため、未認証接続の積み上げで正規"
                "接続を締め出せる",
        proposal=proposal,
        rollback="変えた行を元に戻して再読み込みする")]


def _weak_ca_sig_algos(settings) -> bool:
    """弱いCA署名方式が実効か Match 配下で有効か。

    CASignatureAlgorithms で ssh-rsa (SHA-1 署名)・ssh-dss を
    有効化すると、証明書認証で偽造しやすいCA署名でも
    通りうる。PubkeyAcceptedAlgorithms を絞っていても
    証明書の署名検証は別に効くため単独で所見にする
    (既定ではどちらも無効)。
    """
    return _sshd_setting_match(
        settings, "casigalgos", _pubkey_algos_weak)


def _weak_ca_sig_algos_finding(subject, host_name, proposal):
    return [Finding(
        rule_id="R-ORINA-SSH-PASSWORD",
        subject=subject,
        summary=f"{host_name}のSSHは CASignatureAlgorithms で"
                "弱いCA署名方式 (ssh-rsa の SHA-1 署名・ssh-dss) が"
                "有効で、偽造しやすいCA署名の証明書でも"
                "認証が通りうる",
        proposal=proposal,
        rollback="変えた行を元に戻して再読み込みする")]


def _usedns_yes(settings) -> bool:
    """UseDNS が全体設定で yes か。

    UseDNS yes では接続元の逆引き名が AllowUsers 等の
    ホスト名パターンや hostbased の信頼判定に使われ、
    逆引きを支配する接続元が信頼済みホスト名を名乗って
    成功しうる。UseDNS は Match 配下では使えない指令の
    ため全体設定だけを見る (既定は no)。
    """
    return settings.get("usedns") == "yes"


def _usedns_finding(subject, host_name, proposal):
    return [Finding(
        rule_id="R-ORINA-SSH-PASSWORD",
        subject=subject,
        summary=f"{host_name}のSSHは UseDNS が有効で、"
                "接続元の逆引き名が信頼判定に使われるため、"
                "逆引きを支配する接続元が信頼済みホスト名を"
                "名乗って成功しうる",
        proposal=proposal,
        rollback="変えた行を元に戻して再読み込みする")]


def _compression_yes(settings) -> bool:
    """Compression が全体設定で yes か。

    Compression yes では認証が終わる前から圧縮が効き、
    未認証の接続元が圧縮処理へ細工した入力を送り込める。
    既定の delayed は認証成功後に圧縮を始めるため安全側で、
    no も沈黙する。Compression は Match 配下では使えない
    指令のため全体設定だけを見る (既定は delayed)。
    """
    return settings.get("compression") == "yes"


def _compression_finding(subject, host_name, proposal):
    return [Finding(
        rule_id="R-ORINA-SSH-PASSWORD",
        subject=subject,
        summary=f"{host_name}のSSHは Compression が yes で、"
                "認証が終わる前から圧縮が効くため、未認証の"
                "接続元が圧縮処理へ細工した入力を送り込める",
        proposal=proposal,
        rollback="変えた行を元に戻して再読み込みする")]


def _persourcepenalties_no(settings) -> bool:
    """PerSourcePenalties が全体設定で no か。

    no だと認証失敗や接続の異常終了を繰り返す接続元への
    ペナルティ (次回接続の遅延・拒否) が効かず、総当たりや
    接続の荒らしを同じ速さで続けられる。PerSourcePenalties
    は Match 配下では使えない指令のため全体設定だけを見る
    (既定は yes)。明示された no だけを単独で所見にする。
    """
    return settings.get("persourcepenalties") == "no"


def _persourcepenalties_finding(subject, host_name, proposal):
    return [Finding(
        rule_id="R-ORINA-SSH-PASSWORD",
        subject=subject,
        summary=f"{host_name}のSSHは PerSourcePenalties が "
                "no で、認証失敗を繰り返す接続元への"
                "ペナルティが効かず、総当たりを同じ速さで"
                "続けられる",
        proposal=proposal,
        rollback="変えた行を元に戻して再読み込みする")]


def _gssapistrictacceptorcheck_no(settings) -> bool:
    """GSSAPIStrictAcceptorCheck が全体設定で no か。

    no だと GSSAPI の受け手の鍵が接続元が想定した鍵と
    一致しなくてもよく、委任された Kerberos 資格情報を
    意図と違う受け手へ渡しうる。GSSAPIStrictAcceptorCheck
    は Match 配下では使えない指令のため全体設定だけを
    見る (既定は yes)。明示された no だけを単独で
    所見にする。
    """
    return settings.get("gssapistrictacceptorcheck") == "no"


def _gssapistrictacceptorcheck_finding(subject, host_name,
                                       proposal):
    return [Finding(
        rule_id="R-ORINA-SSH-PASSWORD",
        subject=subject,
        summary=f"{host_name}のSSHは "
                "GSSAPIStrictAcceptorCheck が no で、"
                "委任された Kerberos 資格情報を意図と違う"
                "受け手へ渡しうる",
        proposal=proposal,
        rollback="変えた行を元に戻して再読み込みする")]


def _rsa_size_low(value) -> bool:
    try:
        return int(value) < 2048
    except (TypeError, ValueError):
        return False


def _required_rsa_size_low(settings) -> bool:
    """RequiredRSASize が 2048 未満か Match 配下で下げられているか。

    2048 未満では 1024bit 等の弱い RSA 鍵でも公開鍵認証が
    通り、鍵の推測・因数分解の余地が残る。設定なしの既定
    (1024) は明示設定だけを対象とする従来方針どおり沈黙し、
    明示的に緩めた設定だけを単独で所見にする。
    """
    return _sshd_setting_match(
        settings, "requiredrsasize", _rsa_size_low)


def _required_rsa_size_finding(subject, host_name, proposal):
    return [Finding(
        rule_id="R-ORINA-SSH-PASSWORD",
        subject=subject,
        summary=f"{host_name}のSSHは RequiredRSASize が "
                "2048 未満で、弱い RSA 鍵でも公開鍵認証が"
                "通りうる",
        proposal=proposal,
        rollback="変えた行を元に戻して再読み込みする")]


def _rekeylimit_zero(value) -> bool:
    # RekeyLimit 0 (0K 等の単位付き 0 も含む) は再鍵交換の
    # 無効化。default や正の量では沈黙する
    if value is None:
        return False
    text = value.strip().lower()
    if text and text[-1] in "kmg":
        text = text[:-1]
    return text.isdigit() and int(text) == 0


def _rekeylimit_disabled(settings) -> bool:
    """RekeyLimit が 0 か Match 配下で 0 か。

    0 ではセッション鍵の再交換が無効になり、長時間の接続で
    同じ鍵のまま大量のデータを暗号化し続ける。設定なしの
    既定 (暗号方式ごとの上限) では沈黙し、明示的に無効化
    した設定だけを単独で所見にする。
    """
    return _sshd_setting_match(
        settings, "rekeylimit", _rekeylimit_zero)


def _rekeylimit_finding(subject, host_name, proposal):
    return [Finding(
        rule_id="R-ORINA-SSH-PASSWORD",
        subject=subject,
        summary=f"{host_name}のSSHは RekeyLimit が 0 で、"
                "セッション鍵の再交換が無効になっており、"
                "長時間の接続で同じ鍵を使い続けうる",
        proposal=proposal,
        rollback="変えた行を元に戻して再読み込みする")]


def _acceptenv_dangerous(value) -> bool:
    """AcceptEnv のパターンが動的リンカ系の変数名に当たるか。

    AcceptEnv * や LD_*・DYLD_* を許すと、接続元が送った
    LD_PRELOAD 等がセッションの環境変数に入り、ログイン
    シェルやコマンドの起動時に任意のライブラリを読み込ま
    せられる。パターンが LD_PRELOAD・LD_LIBRARY_PATH・
    DYLD_INSERT_LIBRARIES のいずれかに一致すれば危険とする
    (LANG・LC_* 等の通常の受け入れは沈黙)。
    """
    targets = ("LD_PRELOAD", "LD_LIBRARY_PATH",
               "DYLD_INSERT_LIBRARIES")
    return any(fnmatch.fnmatchcase(target, token.upper())
               for token in (value or "").split()
               for target in targets)


def _acceptenv_danger(settings) -> bool:
    return settings.get("acceptenv_danger") == "yes"


def _acceptenv_finding(subject, host_name, proposal):
    return [Finding(
        rule_id="R-ORINA-SSH-PASSWORD",
        subject=subject,
        summary=f"{host_name}のSSHは AcceptEnv で全変数か"
                "動的リンカ系 (LD_・DYLD_) の環境変数を"
                "接続元から受け入れており、LD_PRELOAD 等で"
                "任意のライブラリを読み込ませられる",
        proposal=proposal,
        rollback="変えた行を元に戻して再読み込みする")]


def _weak_hostbased_algos(settings) -> bool:
    """弱い hostbased 署名方式が実効か Match 配下で有効か。

    HostbasedAcceptedAlgorithms (旧名 HostbasedKeyTypes) で
    ssh-rsa (SHA-1 署名)・ssh-dss を有効化すると、hostbased
    認証で偽造しやすい署名でも通りうる。HostbasedAuthentication
    の所見とは別に、方式だけ緩めた設定も単独で所見にする
    (既定ではどちらも無効)。
    """
    return _sshd_setting_match(
        settings, "hostbasedalgos", _pubkey_algos_weak)


def _weak_hostbased_algos_finding(subject, host_name, proposal):
    return [Finding(
        rule_id="R-ORINA-SSH-PASSWORD",
        subject=subject,
        summary=f"{host_name}のSSHは "
                "HostbasedAcceptedAlgorithms で弱い署名方式 "
                "(ssh-rsa の SHA-1 署名・ssh-dss) が有効で、"
                "偽造しやすい署名の hostbased 認証でも"
                "認証が通りうる",
        proposal=proposal,
        rollback="変えた行を元に戻して再読み込みする")]


def _loglevel_low(settings) -> bool:
    """LogLevel が INFO 未満か Match 配下で下げられているか。

    認証の成功・失敗は INFO で記録されるため、QUIET・FATAL・
    ERROR では認証ログ自体が出ず、成功も失敗急増も巡回から
    見えない。既定は INFO。
    """
    return any(_sshd_setting_is(settings, "loglevel", v)
               for v in ("quiet", "fatal", "error"))


def _loglevel_finding(subject, host_name, proposal):
    return [Finding(
        rule_id="R-ORINA-SSH-PASSWORD",
        subject=subject,
        summary=f"{host_name}のSSHは LogLevel が INFO 未満で、"
                "認証の成功・失敗がログに残らず、未知接続元の"
                "成功や失敗急増を検知できない",
        proposal=proposal,
        rollback="変えた行を元に戻して再読み込みする")]


_CRYPTO_DIRECTIVES = {
    "ciphers": "Ciphers",
    "macs": "MACs",
    "kexalgorithms": "KexAlgorithms",
    "hostkeyalgorithms": "HostKeyAlgorithms",
}


def _crypto_value_weak(key, value) -> bool:
    """暗号方式の指定が弱い方式を含むか。

    CBC・RC4 (arcfour) の暗号、MD5・SHA-1 のMAC、SHA-1 の
    鍵交換 (group1 は1024ビット)、SHA-1 署名・DSA のホスト鍵は
    既定では無効で、明示したときだけ有効になる。コンマ区切りで
    並び、先頭の + (追加)・^ (先頭追加) でも有効になる。
    - (除外) のときだけ有効化ではない。
    """
    if not value or value.startswith("-"):
        return False
    for token in value.lstrip("+^").split(","):
        if key == "ciphers" and (
                token.endswith("-cbc")
                or token.startswith("arcfour")):
            return True
        if key == "macs" and (
                token == "hmac-md5"
                or token.startswith("hmac-md5-")
                or token == "hmac-sha1"
                or token.startswith("hmac-sha1-")
                or token.startswith("hmac-ripemd160")
                or token == "umac-64@openssh.com"):
            return True
        if key == "kexalgorithms" and (
                token in ("diffie-hellman-group1-sha1",
                          "diffie-hellman-group14-sha1",
                          "diffie-hellman-group-exchange-sha1")
                or (token.startswith("gss-")
                    and "-sha1-" in token)):
            return True
        if key == "hostkeyalgorithms" and token in (
                "ssh-rsa", "ssh-dss",
                "ssh-rsa-cert-v01@openssh.com",
                "ssh-dss-cert-v01@openssh.com"):
            return True
    return False


def _weak_crypto_labels(settings) -> list:
    """弱い暗号方式が実効か Match 配下で有効な指令名。"""
    labels = []
    for key, label in _CRYPTO_DIRECTIVES.items():
        effective = settings.get(f"all_{key}",
                                 settings.get(key))
        if _crypto_value_weak(key, effective) or any(
                _crypto_value_weak(key, block.get(key))
                for block in settings.get("match_blocks") or []):
            labels.append(label)
    return labels


def _weak_crypto_finding(subject, host_name, proposal, labels):
    return [Finding(
        rule_id="R-ORINA-SSH-PASSWORD",
        subject=subject,
        summary=f"{host_name}のSSHは {'・'.join(labels)} で"
                "弱い暗号方式 (CBC・RC4・MD5・SHA-1 等) が"
                "有効で、通信の解読やなりすましにつながりうる",
        proposal=proposal,
        rollback="変えた行を元に戻して再読み込みする")]


def _permituserenv_finding(subject, host_name, proposal):
    return [Finding(
        rule_id="R-ORINA-SSH-PASSWORD",
        subject=subject,
        summary=f"{host_name}のSSHは PermitUserEnvironment が"
                "有効で、利用者が環境変数を差し込んで"
                "ログイン時の実行へ影響しうる",
        proposal=proposal,
        rollback="変えた行を元に戻して再読み込みする")]


def _permittunnel_finding(subject, host_name, proposal):
    return [Finding(
        rule_id="R-ORINA-SSH-PASSWORD",
        subject=subject,
        summary=f"{host_name}のSSHは PermitTunnel が有効で、"
                "SSHで入った利用者がtun/tapデバイスで"
                "VPNのように内部ネットワークへ到達できる",
        proposal=proposal,
        rollback="変えた行を元に戻して再読み込みする")]


def _gatewayports_finding(subject, host_name, proposal):
    return [Finding(
        rule_id="R-ORINA-SSH-PASSWORD",
        subject=subject,
        summary=f"{host_name}のSSHは GatewayPorts が公開側で、"
                "SSHで入った利用者がリモート転送の待ち受けを"
                "loopback以外へ開け、内部向けサービスを"
                "外部へさらせる",
        proposal=proposal,
        rollback="変えた行を元に戻して再読み込みする")]


def _rootlogin_finding(subject, host_name, proposal):
    return [Finding(
        rule_id="R-ORINA-SSH-PASSWORD",
        subject=subject,
        summary=f"{host_name}のSSHは PermitRootLogin が yes で、"
                "root へ直接ログインできる。パスワード認証と"
                "重なれば root パスワードの総当たりがそのまま"
                "管理者権限への入口になる",
        proposal=proposal,
        rollback="変えた行を元に戻して再読み込みする")]


def _empty_passwords_finding(subject, host_name, proposal):
    return [Finding(
        rule_id="R-ORINA-SSH-PASSWORD",
        subject=subject,
        summary=f"{host_name}のSSHは PermitEmptyPasswords が"
                "有効で、空パスワードのアカウントがあれば"
                "資格情報なし (none) や空パスワードで"
                "成功しうる",
        proposal=proposal,
        rollback="変えた行を元に戻して再読み込みする")]


def _hostbased_finding(subject, host_name, proposal):
    return [Finding(
        rule_id="R-ORINA-SSH-PASSWORD",
        subject=subject,
        summary=f"{host_name}のSSHは HostbasedAuthentication が"
                "有効で、信頼された接続元ホストからは利用者"
                "本人の鍵・パスワードなしで成功しうる",
        proposal=proposal,
        rollback="変えた行を元に戻して再読み込みする")]


def _strictmodes_finding(subject, host_name, proposal):
    return [Finding(
        rule_id="R-ORINA-SSH-PASSWORD",
        subject=subject,
        summary=f"{host_name}のSSHは StrictModes が無効で、"
                "ホーム・.ssh・authorized_keys が所有者以外から"
                "書き換え可能でも鍵認証が通り、置き換えられた"
                "鍵で成功しうる",
        proposal=proposal,
        rollback="変えた行を元に戻して再読み込みする")]


def check_local_sshd(config_paths=None, read=None,
                     platform_name=None, glob_fn=glob.glob) -> list:
    if config_paths is None:
        # Windows単体の OpenSSH 設定は ProgramData 配下にある。
        # /etc だけ見ると設定があっても素通りする
        windows = (os.name if platform_name is None
                   else platform_name) == "nt"
        config_paths = ("C:\\ProgramData\\ssh\\sshd_config",) \
            if windows else ("/etc/ssh/sshd_config",)
    read = read or _read_sshd_config_text
    for path in config_paths:
        settings = _sshd_auth_settings_in_file(
            path, read, glob_fn, frozenset(), 0, {})
        if settings is _SSHD_CONFIG_MISSING:
            continue
        if settings is _SSHD_CONFIG_UNREADABLE:
            return [Finding(
                rule_id="R-ORINA-SSH-UNKNOWN",
                subject="local:sshd",
                summary="この機体のSSH設定を読めなかったため、"
                        "パスワード認証が無効か確認できない",
                proposal="設定ファイルの権限を緩めず、読める"
                         "ユーザーで巡回するか、手元で "
                         "PasswordAuthentication の実効値を"
                         "確かめる",
                rollback="確認だけなので戻しは不要")]
        # Match all 配下の値は全接続で全体設定を上書きする
        value = settings.get("all_password",
                             settings.get("password"))
        authmethods = settings.get("all_authmethods",
                                   settings.get("authmethods"))
        kbd = settings.get("all_kbd", settings.get("kbd"))
        # UsePAM も Match all 配下が全体設定を上書きする。
        # 全体だけ見ると、Match all で有効化された PAM 経由の
        # パスワード認証を見逃し、無効化済みでも誤報する
        usepam = settings.get("all_usepam",
                              settings.get("usepam"))
        match_password, match_kbd, match_alone = \
            _match_blocks_effective(settings.get("match_blocks"))
        weak_crypto = _weak_crypto_labels(settings)
        empty_finding = (_empty_passwords_finding(
            "local:sshd", "この機体",
            "PermitEmptyPasswords の yes を no に変える "
            "(全体・Match 配下とも。無ければ既定は no)。"
            "sshd を再読み込みする")
            if _empty_passwords_yes(settings) else []) + (
            _hostbased_finding(
            "local:sshd", "この機体",
            "HostbasedAuthentication の yes を no に変える "
            "(全体・Match 配下とも。無ければ既定は no)。"
            "sshd を再読み込みする")
            if _hostbased_yes(settings) else []) + (
            _strictmodes_finding(
            "local:sshd", "この機体",
            "変更前にホーム・.ssh・authorized_keys の所有者と"
            "権限を直し、StrictModes の no を yes に変える "
            "(全体・Match 配下とも。無ければ既定は yes)。"
            "sshd を再読み込みする")
            if _strictmodes_no(settings) else []) + (
            _rootlogin_finding(
            "local:sshd", "この機体",
            "PermitRootLogin の yes を prohibit-password か no "
            "に変える (全体・Match 配下とも。無ければ既定は "
            "prohibit-password)。sshd を再読み込みする")
            if _rootlogin_yes(settings) else []) + (
            _gatewayports_finding(
            "local:sshd", "この機体",
            "GatewayPorts の yes・clientspecified を no に変える "
            "(全体・Match 配下とも。無ければ既定は no)。"
            "sshd を再読み込みする")
            if _gatewayports_open(settings) else []) + (
            _permittunnel_finding(
            "local:sshd", "この機体",
            "PermitTunnel の yes・ethernet・point-to-point を "
            "no に変える (全体・Match 配下とも。無ければ既定は "
            "no)。sshd を再読み込みする")
            if _permittunnel_open(settings) else []) + (
            _permituserenv_finding(
            "local:sshd", "この機体",
            "PermitUserEnvironment の yes・変数名パターンを "
            "no に変える (全体・Match 配下とも。無ければ既定は "
            "no)。sshd を再読み込みする")
            if _permituserenv_open(settings) else []) + (
            _weak_pubkey_algos_finding(
            "local:sshd", "この機体",
            "PubkeyAcceptedAlgorithms から ssh-rsa・ssh-dss を"
            "外す (全体・Match 配下とも。RSA鍵は rsa-sha2-256・"
            "rsa-sha2-512 で通る)。sshd を再読み込みする")
            if _weak_pubkey_algos(settings) else []) + (
            _x11forwarding_finding(
            "local:sshd", "この機体",
            "X11Forwarding の yes を no に変える "
            "(全体・Match 配下とも。無ければ既定は no)。"
            "sshd を再読み込みする")
            if _x11forwarding_yes(settings) else []) + (
            _x11uselocalhost_finding(
            "local:sshd", "この機体",
            "X11UseLocalhost の no を yes に変える "
            "(全体・Match 配下とも。無ければ既定は yes)。"
            "sshd を再読み込みする")
            if _x11uselocalhost_no(settings) else []) + (
            _gssapi_finding(
            "local:sshd", "この機体",
            "GSSAPIAuthentication の yes を no に変える "
            "(全体・Match 配下とも。無ければ既定は no)。"
            "sshd を再読み込みする")
            if _gssapi_yes(settings) else []) + (
            _gssapikeyexchange_finding(
            "local:sshd", "この機体",
            "GSSAPIKeyExchange の yes を no に変える "
            "(全体設定。無ければ既定は no)。"
            "sshd を再読み込みする")
            if _gssapikeyexchange_yes(settings) else []) + (
            _kerberos_finding(
            "local:sshd", "この機体",
            "KerberosAuthentication の yes を no に変える "
            "(全体・Match 配下とも。無ければ既定は no)。"
            "sshd を再読み込みする")
            if _kerberos_yes(settings) else []) + (
            _logingrace_finding(
            "local:sshd", "この機体",
            "LoginGraceTime の 0 を 120 等の有限の秒数に変える "
            "(全体・Match 配下とも。無ければ既定は 120 秒)。"
            "sshd を再読み込みする")
            if _logingrace_zero(settings) else []) + (
            _clientalive_finding(
            "local:sshd", "この機体",
            "ClientAliveInterval の 0 を 300 等の有限の秒数に"
            "変える (全体・Match 配下とも)。sshd を"
            "再読み込みする")
            if _clientalive_zero(settings) else []) + (
            _tcpkeepalive_finding(
            "local:sshd", "この機体",
            "TCPKeepAlive の yes を no に変える "
            "(全体・Match 配下とも。生存確認は "
            "ClientAliveInterval で行う)。sshd を"
            "再読み込みする")
            if _tcpkeepalive_yes(settings) else []) + (
            _tcpforwarding_finding(
            "local:sshd", "この機体",
            "AllowTcpForwarding の yes・all・local・remote を "
            "no に変える (全体・Match 配下とも。転送が要る"
            "利用者だけ Match で絞る)。sshd を再読み込みする")
            if _tcpforwarding_open(settings) else []) + (
            _agentforwarding_finding(
            "local:sshd", "この機体",
            "AllowAgentForwarding の yes を no に変える "
            "(全体・Match 配下とも。転送が要る利用者だけ "
            "Match で絞る)。sshd を再読み込みする")
            if _agentforwarding_yes(settings) else []) + (
            _permituserrc_finding(
            "local:sshd", "この機体",
            "PermitUserRC の yes を no に変える "
            "(全体・Match 配下とも。rc が要る利用者だけ "
            "Match で絞る)。sshd を再読み込みする")
            if _permituserrc_yes(settings) else []) + (
            _streamlocalforwarding_finding(
            "local:sshd", "この機体",
            "AllowStreamLocalForwarding の yes・all・local・"
            "remote を no に変える (全体・Match 配下とも。"
            "転送が要る利用者だけ Match で絞る)。sshd を"
            "再読み込みする")
            if _streamlocalforwarding_open(settings) else []) + (
            _ignorerhosts_finding(
            "local:sshd", "この機体",
            "IgnoreRhosts の no を yes に変える "
            "(全体・Match 配下とも。無ければ既定は yes)。"
            "sshd を再読み込みする")
            if _ignorerhosts_no(settings) else []) + (
            _hostbasedpacketname_finding(
            "local:sshd", "この機体",
            "HostbasedUsesNameFromPacketOnly の yes を no に"
            "変える (全体・Match 配下とも。無ければ既定は "
            "no)。sshd を再読み込みする")
            if _hostbasedpacketname_yes(settings) else []) + (
            _maxauthtries_finding(
            "local:sshd", "この機体",
            "MaxAuthTries の 7 以上を 6 以下に変える "
            "(全体・Match 配下とも。無ければ既定は 6)。"
            "sshd を再読み込みする")
            if _maxauthtries_high(settings) else []) + (
            _maxsessions_finding(
            "local:sshd", "この機体",
            "MaxSessions の 11 以上を 10 以下に変える "
            "(全体・Match 配下とも。無ければ既定は 10)。"
            "sshd を再読み込みする")
            if _maxsessions_high(settings) else []) + (
            _clientalivecount_finding(
            "local:sshd", "この機体",
            "ClientAliveCountMax の 4 以上を 3 以下に変える "
            "(全体・Match 配下とも。無ければ既定は 3)。"
            "sshd を再読み込みする")
            if _clientalivecount_high(settings) else []) + (
            _printlastlog_finding(
            "local:sshd", "この機体",
            "PrintLastLog の no を yes に変える "
            "(全体・Match 配下とも。無ければ既定は yes)。"
            "sshd を再読み込みする")
            if _printlastlog_no(settings) else []) + (
            _permittty_finding(
            "local:sshd", "この機体",
            "PermitTTY の yes を no に変える "
            "(全体・Match 配下とも。対話シェルが要る利用者"
            "だけ Match で yes に戻す)。sshd を再読み込みする")
            if _permittty_yes(settings) else []) + (
            _streamlocalbindmask_finding(
            "local:sshd", "この機体",
            "StreamLocalBindMask を 0177 に変える "
            "(全体・Match 配下とも。無ければ既定は 0177)。"
            "sshd を再読み込みする")
            if _streamlocalbindmask_loose(settings) else []) + (
            _streamlocalbindunlink_finding(
            "local:sshd", "この機体",
            "StreamLocalBindUnlink の yes を no に変える "
            "(全体・Match 配下とも。無ければ既定は no)。"
            "sshd を再読み込みする")
            if _streamlocalbindunlink_yes(settings) else []) + (
            _maxstartups_finding(
            "local:sshd", "この機体",
            "MaxStartups の開始値 11 以上・上限 101 以上を "
            "10:30:100 以下に変える (全体設定のみ。無ければ"
            "既定は 10:30:100)。sshd を再読み込みする")
            if _maxstartups_loose(settings) else []) + (
            _weak_ca_sig_algos_finding(
            "local:sshd", "この機体",
            "CASignatureAlgorithms から ssh-rsa・ssh-dss を"
            "外す (全体・Match 配下とも。RSAのCAは "
            "rsa-sha2-256・rsa-sha2-512 で通る)。sshd を"
            "再読み込みする")
            if _weak_ca_sig_algos(settings) else []) + (
            _usedns_finding(
            "local:sshd", "この機体",
            "UseDNS の yes を no に変える (全体設定のみ。"
            "無ければ既定は no)。sshd を再読み込みする")
            if _usedns_yes(settings) else []) + (
            _compression_finding(
            "local:sshd", "この機体",
            "Compression の yes を delayed か no に変える "
            "(全体設定のみ。無ければ既定は delayed)。sshd を"
            "再読み込みする")
            if _compression_yes(settings) else []) + (
            _persourcepenalties_finding(
            "local:sshd", "この機体",
            "PerSourcePenalties の no を yes に変える "
            "(全体設定のみ。無ければ既定は yes)。"
            "sshd を再読み込みする")
            if _persourcepenalties_no(settings) else []) + (
            _gssapistrictacceptorcheck_finding(
            "local:sshd", "この機体",
            "GSSAPIStrictAcceptorCheck の no を yes に変える "
            "(全体設定のみ。無ければ既定は yes)。"
            "sshd を再読み込みする")
            if _gssapistrictacceptorcheck_no(settings)
            else []) + (
            _required_rsa_size_finding(
            "local:sshd", "この機体",
            "RequiredRSASize を 2048 以上に変える "
            "(全体・Match 配下とも。2048 未満の RSA 鍵は"
            "作り直す)。sshd を再読み込みする")
            if _required_rsa_size_low(settings) else []) + (
            _rekeylimit_finding(
            "local:sshd", "この機体",
            "RekeyLimit の 0 を default か正の量に変える "
            "(全体・Match 配下とも。無ければ既定の上限で"
            "再交換される)。sshd を再読み込みする")
            if _rekeylimit_disabled(settings) else []) + (
            _acceptenv_finding(
            "local:sshd", "この機体",
            "AcceptEnv から * と LD_・DYLD_ に当たるパターンを"
            "外し、LANG・LC_* 等の必要な変数名だけに絞る "
            "(複数行とも。無ければ既定は受け入れなし)。"
            "sshd を再読み込みする")
            if _acceptenv_danger(settings) else []) + (
            _weak_hostbased_algos_finding(
            "local:sshd", "この機体",
            "HostbasedAcceptedAlgorithms から ssh-rsa・ssh-dss を"
            "外す (全体・Match 配下とも。RSAのホスト鍵は "
            "rsa-sha2-256・rsa-sha2-512 で通る)。sshd を"
            "再読み込みする")
            if _weak_hostbased_algos(settings) else []) + (
            _loglevel_finding(
            "local:sshd", "この機体",
            "LogLevel の QUIET・FATAL・ERROR を INFO 以上に"
            "変える (全体・Match 配下とも。無ければ既定は "
            "INFO)。sshd を再読み込みする")
            if _loglevel_low(settings) else []) + (
            _weak_crypto_finding(
            "local:sshd", "この機体",
            "Ciphers・MACs・KexAlgorithms・"
            "HostKeyAlgorithms から弱い方式 (CBC・arcfour・"
            "hmac-md5・hmac-sha1・group1/group14-sha1・"
            "ssh-rsa・ssh-dss 等) を外す。"
            "無ければ既定の強い方式だけが有効。"
            "sshd を再読み込みする", weak_crypto)
            if weak_crypto else [])
        if authmethods is not None and not \
                _authmethods_password_alone(authmethods):
            # AuthenticationMethods が鍵必須等に絞っていれば
            # パスワード単独では入れない。ただし Match 配下で
            # 単独に戻る代替案があれば、その接続では通る
            alone = match_alone
            # 全体が no でも、Match 配下で有効化されていれば
            # その接続では単独代替案が通る
            if (alone & {"password", "any"} and (value != "no" or
                    match_password)) or (
                    alone & {"keyboard-interactive", "any"}
                    and usepam == "yes"
                    and (kbd != "no" or
                         match_kbd)):
                return [Finding(
                    rule_id="R-ORINA-SSH-PASSWORD",
                    subject="local:sshd",
                    summary="この機体のSSHは全体では"
                            "AuthenticationMethods で絞られていても、"
                            "Match 条件に合う接続ではパスワード"
                            "単独で認証が通る",
                    proposal="Match 配下の AuthenticationMethods "
                             "からパスワード単独の代替案を外すか、"
                             "その Match ブロックを外す。sshd を"
                             "再読み込みする",
                    rollback="変えた行を元に戻して再読み込みする")] + empty_finding
            return empty_finding
        # 単独代替案が password か keyboard-interactive の
        # 一方だけなら、他方の方式が有効でもその方式では
        # 認証が通らない。any・未指定のときだけ両方を見る
        alone = _authmethods_password_alone_set(authmethods) \
            if authmethods is not None else None
        password_allowed = alone is None or bool(
            alone & {"any", "password"})
        kbd_allowed = alone is None or bool(
            alone & {"any", "keyboard-interactive"})
        if value == "no":
            # 全体が無効でも Match 配下の有効化は条件に合う
            # 接続で全体設定を上書きする。相手は出さない
            if (password_allowed
                    and match_password) or (
                    kbd_allowed
                    and match_kbd
                    and usepam == "yes"):
                return [Finding(
                    rule_id="R-ORINA-SSH-PASSWORD",
                    subject="local:sshd",
                    summary="この機体のSSHは全体ではパスワード"
                            "認証が無効でも、Match 条件に合う"
                            "接続ではパスワード認証が有効",
                    proposal="Match 配下の PasswordAuthentication "
                             "と KbdInteractiveAuthentication "
                             "(旧名 ChallengeResponseAuthentication "
                             "を含む) の yes を no に変えるか、"
                             "その Match ブロックを外す。sshd を"
                             "再読み込みする",
                    rollback="変えた行を元に戻して再読み込みする")] + empty_finding
            # UsePAM が有効で keyboard-interactive が no でない
            # (既定は有効) と、PAM 経由のパスワード認証が残る。
            # UsePAM 明示なし・no の機体ではこの経路は無いため
            # 誤報にしない
            if not kbd_allowed \
                    or usepam != "yes" \
                    or kbd == "no":
                return empty_finding
            return [Finding(
                rule_id="R-ORINA-SSH-PASSWORD",
                subject="local:sshd",
                summary="この機体のSSHは PasswordAuthentication が"
                        "無効でも、UsePAM と keyboard-interactive "
                        "経由のパスワード認証が"
                        + ("明示的に有効"
                           if kbd == "yes"
                           else "既定のまま有効"),
                proposal="最初の KbdInteractiveAuthentication 設定を"
                         " no に変える (無ければ Include や Match "
                         "より前に追加する。旧名 "
                         "ChallengeResponseAuthentication の先行設定"
                         "も同じ設定として効く)。sshd を"
                         "再読み込みする",
                rollback="変えた行を元に戻して再読み込みする")] + empty_finding
        if not password_allowed:
            # AuthenticationMethods が keyboard-interactive
            # 単独なら、PasswordAuthentication が有効でも
            # その方式では通らない。UsePAM 経由で実際に
            # 通る場合だけ所見にする
            if usepam != "yes" or (
                    kbd == "no"
                    and not match_kbd):
                return empty_finding
            return [Finding(
                rule_id="R-ORINA-SSH-PASSWORD",
                subject="local:sshd",
                summary="この機体のSSHは AuthenticationMethods "
                        "が keyboard-interactive 単独で、UsePAM "
                        "経由のパスワード認証が有効",
                proposal="最初の KbdInteractiveAuthentication "
                         "設定を no に変えるか、"
                         "AuthenticationMethods を鍵必須へ変える。"
                         "sshd を再読み込みする",
                rollback="変えた行を元に戻して再読み込みする")] + empty_finding
        return [Finding(
            rule_id="R-ORINA-SSH-PASSWORD",
            subject="local:sshd",
            summary="この機体のSSHでパスワード認証が"
                    + ("明示的に有効" if value == "yes"
                       else "既定のまま有効"),
            proposal="最初の PasswordAuthentication 設定を no に"
                     "変える (無ければ Include や Match より前に"
                     "追加する)。末尾への追加は先行設定に負けて"
                     "効かない。UsePAM が有効な機体では "
                     "KbdInteractiveAuthentication も no にする。"
                     "sshd を再読み込みする",
            rollback="変えた行を元に戻して再読み込みする")] + empty_finding
    return []

_WINDOWS_CONFIG_REMOTE = (
    "[Console]::OutputEncoding=[Text.Encoding]::UTF8; "
    "Get-Content C:\\ProgramData\\ssh\\sshd_config "
    "-ErrorAction SilentlyContinue | "
    # Match 行も拾わないと、条件付きの no を全体設定と誤読する
    "Where-Object { $_ -match "
    "'^\\s*(PasswordAuthentication|AuthenticationMethods"
    "|PermitEmptyPasswords|HostbasedAuthentication|StrictModes"
    "|PermitRootLogin|GatewayPorts|PermitTunnel"
    "|PermitUserEnvironment|PermitUserRC"
    "|PubkeyAcceptedAlgorithms"
    "|PubkeyAcceptedKeyTypes|X11Forwarding|X11UseLocalhost"
    "|GSSAPIAuthentication|GSSAPIKeyExchange"
    "|KerberosAuthentication"
    "|LogLevel|LoginGraceTime|ClientAliveInterval|TCPKeepAlive"
    "|AllowTcpForwarding"
    "|AllowAgentForwarding|AllowStreamLocalForwarding"
    "|IgnoreRhosts|HostbasedUsesNameFromPacketOnly|MaxAuthTries|MaxSessions"
    "|ClientAliveCountMax|PrintLastLog|PermitTTY"
    "|StreamLocalBindMask|StreamLocalBindUnlink"
    "|MaxStartups|CASignatureAlgorithms|UseDNS|Compression"
    "|PerSourcePenalties|GSSAPIStrictAcceptorCheck"
    "|RequiredRSASize|RekeyLimit|AcceptEnv"
    "|HostbasedAcceptedAlgorithms|HostbasedKeyTypes"
    "|Ciphers|MACs"
    "|KexAlgorithms|HostKeyAlgorithms|Match)(\\s|=|$)' }")


def _ssh_cmd(target, remote, *, known_hosts="", proxy_command="",
             identity=""):
    if not target or any(c in target for c in " \t;|&$`"):
        raise ValueError("SSH対象が不正")
    cmd = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=20"]
    if identity:
        cmd += ["-i", identity, "-o", "IdentitiesOnly=yes"]
    if known_hosts:
        cmd += ["-o", f"UserKnownHostsFile={known_hosts}"]
    if proxy_command:
        cmd += ["-o", f"ProxyCommand={proxy_command}"]
    return cmd + [target, remote]


def _host_subject(label: str, part: str) -> str:
    # 従来の単一機の subject は変えず、名前つき機体だけ分ける
    return f"windows:{part}" if label == "windows" \
        else f"windows:{label}:{part}"


def _host_name(label: str) -> str:
    return "Windows機" if label == "windows" else f"Windows機 ({label})"


def _unreachable_finding(host: WindowsHost) -> Finding:
    if host.expected_offline:
        return Finding(
            rule_id="R-ORINA-HOST-OFFLINE",
            subject=_host_subject(host.label, "reachability"),
            summary=f"{_host_name(host.label)}は停止中として"
                    "登録されており到達できない (想定内)",
            proposal="起動したら expected_offline を外して"
                     "巡回対象へ戻す",
            rollback="設定だけなので戻しは不要")
    return Finding(
        rule_id="R-ORINA-HOST-UNREACHABLE",
        subject=_host_subject(host.label, "reachability"),
        summary=f"{_host_name(host.label)}へSSHで到達できず"
                "状態を確認できない",
        proposal="電源・ネットワーク・sshd の状態を手元で確かめる。"
                 "停止中が想定内なら expected_offline として登録する",
        rollback="確認だけなので戻しは不要")


def _sshd_match_password_yes(config_text: str) -> bool:
    """Match 配下で PasswordAuthentication が有効か。

    全体が no でも条件に合う接続では上書きされる。同じ
    ブロック内では最初の値が使われる。条件の相手は返さない。
    """
    block = None
    block_seen = False
    all_seen = False
    for line in config_text.splitlines():
        stripped = line.strip().lstrip("\ufeff")
        if not stripped or stripped.startswith("#"):
            continue
        kind = _match_block_kind(stripped)
        if kind:
            block = kind
            block_seen = False
            continue
        if block is None or block_seen:
            continue
        match = re.match(
            r"(?i)PasswordAuthentication(?:\s*=\s*|\s+)(\S+)",
            stripped)
        if match:
            block_seen = True
            if block == "all":
                # 先行する Match all の値があれば後続の
                # 条件付き有効化は効かない
                all_seen = True
            elif not all_seen \
                    and _sshd_unquote(match.group(1)).lower() == "yes":
                return True
    return False


def _sshd_authmethods_in_text(config_text: str):
    """実効の AuthenticationMethods と Match 配下の単独代替案。

    Match all 配下の値は全接続で全体設定を上書きする。
    """
    global_value = None
    all_value = None
    match_alone = set()
    block = None
    block_seen = False
    for line in config_text.splitlines():
        stripped = line.strip().lstrip("\ufeff")
        if not stripped or stripped.startswith("#"):
            continue
        kind = _match_block_kind(stripped)
        if kind:
            block = kind
            block_seen = False
            continue
        match = re.match(
            r"(?i)AuthenticationMethods(?:\s*=\s*|\s+)(\S.*)$",
            stripped)
        if not match:
            continue
        value = " ".join(
            _sshd_value_tokens(match.group(1))).lower()
        if block == "all":
            if not block_seen:
                block_seen = True
                if all_value is None:
                    all_value = value
        elif block == "match":
            if not block_seen:
                block_seen = True
                if all_value is None:
                    # ブロックごとに方式が違う場合、先頭だけ
                    # 残すと有効な方式のブロックを見逃す
                    match_alone.update(
                        _authmethods_password_alone_set(value))
        elif global_value is None:
            global_value = value
    effective = all_value if all_value is not None \
        else global_value
    return effective, match_alone


def _sshd_match_blocks_in_text(config_text: str):
    """条件付き Match ブロックごとの認証設定 (相手は含めない)。

    先行する Match all の値がある設定は、後続の条件付き
    ブロックでは効かないため記録しない。
    """
    blocks = []
    block = None
    current = None
    all_keys = set()
    for line in config_text.splitlines():
        stripped = line.strip().lstrip("\ufeff")
        if not stripped or stripped.startswith("#"):
            continue
        kind = _match_block_kind(stripped)
        if kind:
            block = kind
            current = {} if kind == "match" else None
            if current is not None:
                blocks.append(current)
            continue
        match = re.match(
            r"(?i)(PasswordAuthentication|AuthenticationMethods"
            r"|PermitEmptyPasswords|HostbasedAuthentication|StrictModes"
            r"|PermitRootLogin|GatewayPorts|PermitTunnel"
            r"|PermitUserEnvironment|PubkeyAcceptedAlgorithms"
            r"|PubkeyAcceptedKeyTypes|X11Forwarding|GSSAPIAuthentication|LogLevel"
            r"|Ciphers|MACs|KexAlgorithms|HostKeyAlgorithms"
            r"|CASignatureAlgorithms)"
            r"(?:\s*=\s*|\s+)(\S.*)$", stripped)
        if not match:
            continue
        key = _SSHD_AUTH_KEYS[match.group(1).lower()]
        if key == "authmethods":
            value = " ".join(
                _sshd_value_tokens(match.group(2))).lower()
        else:
            value = _sshd_unquote(match.group(2).split()[0]).lower()
        if block == "all":
            all_keys.add(key)
        elif block == "match" and current is not None \
                and key not in current and key not in all_keys:
            current[key] = value
    return blocks


def _sshd_setting_is_in_text(config_text: str, directive: str,
                             target: str) -> bool:
    """Windows機の設定本文で認証設定が target か。

    全体は最初の値、Match all は全体を上書きし、条件付き
    Match の値はその接続で上書きする。同じブロック内では
    最初の値が使われる。条件の相手は返さない。
    """
    global_value = None
    all_value = None
    match_target = False
    block = None
    block_seen = False
    for line in config_text.splitlines():
        stripped = line.strip().lstrip("\ufeff")
        if not stripped or stripped.startswith("#"):
            continue
        kind = _match_block_kind(stripped)
        if kind:
            block = kind
            block_seen = False
            continue
        match = re.match(
            rf"(?i){directive}(?:\s*=\s*|\s+)(\S+)",
            stripped)
        if not match:
            continue
        value = _sshd_unquote(match.group(1)).lower()
        if block is None:
            if global_value is None:
                global_value = value
        elif not block_seen:
            block_seen = True
            if block == "all":
                if all_value is None:
                    all_value = value
            elif all_value is None and value == target:
                match_target = True
    effective = all_value if all_value is not None else global_value
    return effective == target or match_target


def _sshd_setting_yes_in_text(config_text: str,
                              directive: str) -> bool:
    return _sshd_setting_is_in_text(config_text, directive, "yes")


def _sshd_setting_match_in_text(config_text: str, directive: str,
                                predicate) -> bool:
    """Windows機の設定本文で実効値か Match 配下の値が
    predicate を満たすか。全体は最初の値、Match all は
    全体を上書きし、条件付き Match の値はその接続で
    上書きする。同じブロック内では最初の値が使われる。
    """
    global_value = None
    all_value = None
    match_hit = False
    block = None
    block_seen = False
    for line in config_text.splitlines():
        stripped = line.strip().lstrip("\ufeff")
        if not stripped or stripped.startswith("#"):
            continue
        kind = _match_block_kind(stripped)
        if kind:
            block = kind
            block_seen = False
            continue
        match = re.match(
            rf"(?i){directive}(?:\s*=\s*|\s+)(\S+)",
            stripped)
        if not match:
            continue
        value = _sshd_unquote(match.group(1)).lower()
        if block is None:
            if global_value is None:
                global_value = value
        elif not block_seen:
            block_seen = True
            if block == "all":
                if all_value is None:
                    all_value = value
            elif all_value is None and predicate(value):
                match_hit = True
    effective = all_value if all_value is not None else global_value
    return (effective is not None and predicate(effective)) \
        or match_hit


def _empty_passwords_yes_in_text(config_text: str) -> bool:
    return _sshd_setting_yes_in_text(
        config_text, "PermitEmptyPasswords")


def _hostbased_yes_in_text(config_text: str) -> bool:
    return _sshd_setting_yes_in_text(
        config_text, "HostbasedAuthentication")


def _strictmodes_no_in_text(config_text: str) -> bool:
    return _sshd_setting_is_in_text(
        config_text, "StrictModes", "no")


def _rootlogin_yes_in_text(config_text: str) -> bool:
    return _sshd_setting_yes_in_text(
        config_text, "PermitRootLogin")


def _gatewayports_open_in_text(config_text: str) -> bool:
    return (_sshd_setting_is_in_text(
                config_text, "GatewayPorts", "yes")
            or _sshd_setting_is_in_text(
                config_text, "GatewayPorts", "clientspecified"))


def _permittunnel_open_in_text(config_text: str) -> bool:
    return any(_sshd_setting_is_in_text(
                   config_text, "PermitTunnel", v)
               for v in ("yes", "ethernet", "point-to-point"))


def _permituserenv_open_in_text(config_text: str) -> bool:
    # yes のほか変数名パターンでも有効なため、no 以外を見る。
    # 全体は最初の値、Match all は全体を上書きし、条件付き
    # Match の値はその接続で上書きする (相手は返さない)
    global_value = None
    all_value = None
    match_open = False
    block = None
    block_seen = False
    for line in config_text.splitlines():
        stripped = line.strip().lstrip("\ufeff")
        if not stripped or stripped.startswith("#"):
            continue
        kind = _match_block_kind(stripped)
        if kind:
            block = kind
            block_seen = False
            continue
        match = re.match(
            r"(?i)PermitUserEnvironment(?:\s*=\s*|\s+)(\S+)",
            stripped)
        if not match:
            continue
        value = _sshd_unquote(match.group(1)).lower()
        if block is None:
            if global_value is None:
                global_value = value
        elif not block_seen:
            block_seen = True
            if block == "all":
                if all_value is None:
                    all_value = value
            elif all_value is None and value != "no":
                match_open = True
    effective = all_value if all_value is not None else global_value
    return effective not in (None, "no") or match_open


def _weak_pubkey_algos_in_text(config_text: str) -> bool:
    # 全体は最初の値、Match all は全体を上書きし、条件付き
    # Match の値はその接続で上書きする (相手は返さない)
    global_value = None
    all_value = None
    match_weak = False
    block = None
    block_seen = False
    for line in config_text.splitlines():
        stripped = line.strip().lstrip("\ufeff")
        if not stripped or stripped.startswith("#"):
            continue
        kind = _match_block_kind(stripped)
        if kind:
            block = kind
            block_seen = False
            continue
        match = re.match(
            r"(?i)PubkeyAccepted(?:Algorithms|KeyTypes)"
            r"(?:\s*=\s*|\s+)(\S+)", stripped)
        if not match:
            continue
        value = _sshd_unquote(match.group(1)).lower()
        if block is None:
            if global_value is None:
                global_value = value
        elif not block_seen:
            block_seen = True
            if block == "all":
                if all_value is None:
                    all_value = value
            elif all_value is None \
                    and _pubkey_algos_weak(value):
                match_weak = True
    effective = all_value if all_value is not None else global_value
    return _pubkey_algos_weak(effective) or match_weak


def _x11forwarding_yes_in_text(config_text: str) -> bool:
    return _sshd_setting_yes_in_text(
        config_text, "X11Forwarding")


def _x11uselocalhost_no_in_text(config_text: str) -> bool:
    # 転送が無効なら待ち受けは開かないため、転送有効時だけ
    return _x11forwarding_yes_in_text(config_text) and \
        _sshd_setting_is_in_text(
            config_text, "X11UseLocalhost", "no")


def _gssapi_yes_in_text(config_text: str) -> bool:
    return _sshd_setting_yes_in_text(
        config_text, "GSSAPIAuthentication")


def _gssapikeyexchange_yes_in_text(config_text: str) -> bool:
    # GSSAPIKeyExchange は Match 配下では使えないため、
    # 最初の Match より前の全体設定の最初の値だけを見る
    for line in config_text.splitlines():
        stripped = line.strip().lstrip("\ufeff")
        if not stripped or stripped.startswith("#"):
            continue
        if _match_block_kind(stripped):
            return False
        match = re.match(
            r"(?i)GSSAPIKeyExchange"
            r"(?:\s*=\s*|\s+)(\S+)", stripped)
        if match:
            return _sshd_unquote(
                match.group(1)).lower() == "yes"
    return False


def _kerberos_yes_in_text(config_text: str) -> bool:
    return _sshd_setting_yes_in_text(
        config_text, "KerberosAuthentication")


def _logingrace_zero_in_text(config_text: str) -> bool:
    return any(_sshd_setting_is_in_text(
                   config_text, "LoginGraceTime", v)
               for v in ("0", "0s"))


def _clientalive_zero_in_text(config_text: str) -> bool:
    return any(_sshd_setting_is_in_text(
                   config_text, "ClientAliveInterval", v)
               for v in ("0", "0s"))


def _tcpkeepalive_yes_in_text(config_text: str) -> bool:
    return _sshd_setting_yes_in_text(
        config_text, "TCPKeepAlive")


def _tcpforwarding_open_in_text(config_text: str) -> bool:
    return any(_sshd_setting_is_in_text(
                   config_text, "AllowTcpForwarding", v)
               for v in ("yes", "all", "local", "remote"))


def _agentforwarding_yes_in_text(config_text: str) -> bool:
    return _sshd_setting_yes_in_text(
        config_text, "AllowAgentForwarding")


def _permituserrc_yes_in_text(config_text: str) -> bool:
    return _sshd_setting_yes_in_text(
        config_text, "PermitUserRC")


def _streamlocalforwarding_open_in_text(config_text: str) -> bool:
    return any(_sshd_setting_is_in_text(
                   config_text, "AllowStreamLocalForwarding", v)
               for v in ("yes", "all", "local", "remote"))


def _ignorerhosts_no_in_text(config_text: str) -> bool:
    return _sshd_setting_is_in_text(
        config_text, "IgnoreRhosts", "no")


def _hostbasedpacketname_yes_in_text(config_text: str) -> bool:
    return _sshd_setting_yes_in_text(
        config_text, "HostbasedUsesNameFromPacketOnly")


def _maxauthtries_high_in_text(config_text: str) -> bool:
    return _sshd_setting_match_in_text(
        config_text, "MaxAuthTries", _maxauthtries_high_value)


def _maxsessions_high_in_text(config_text: str) -> bool:
    return _sshd_setting_match_in_text(
        config_text, "MaxSessions", _maxsessions_high_value)


def _clientalivecount_high_in_text(config_text: str) -> bool:
    return _sshd_setting_match_in_text(
        config_text, "ClientAliveCountMax",
        _clientalivecount_high_value)


def _printlastlog_no_in_text(config_text: str) -> bool:
    return _sshd_setting_is_in_text(
        config_text, "PrintLastLog", "no")


def _permittty_yes_in_text(config_text: str) -> bool:
    return _sshd_setting_yes_in_text(config_text, "PermitTTY")


def _streamlocalbindmask_loose_in_text(config_text: str) -> bool:
    return _sshd_setting_match_in_text(
        config_text, "StreamLocalBindMask",
        _streamlocalbindmask_loose_value)


def _streamlocalbindunlink_yes_in_text(config_text: str) -> bool:
    return _sshd_setting_yes_in_text(
        config_text, "StreamLocalBindUnlink")


def _maxstartups_loose_in_text(config_text: str) -> bool:
    # MaxStartups は Match 配下では使えないため、最初の
    # Match より前の全体設定の最初の値だけを見る
    for line in config_text.splitlines():
        stripped = line.strip().lstrip("\ufeff")
        if not stripped or stripped.startswith("#"):
            continue
        if _match_block_kind(stripped):
            return False
        match = re.match(
            r"(?i)MaxStartups(?:\s*=\s*|\s+)(\S+)", stripped)
        if match:
            return _maxstartups_loose_value(
                _sshd_unquote(match.group(1)).lower())
    return False


def _weak_ca_sig_algos_in_text(config_text: str) -> bool:
    return _sshd_setting_match_in_text(
        config_text, "CASignatureAlgorithms", _pubkey_algos_weak)


def _usedns_yes_in_text(config_text: str) -> bool:
    # UseDNS は Match 配下では使えないため、最初の Match
    # より前の全体設定の最初の値だけを見る
    for line in config_text.splitlines():
        stripped = line.strip().lstrip("\ufeff")
        if not stripped or stripped.startswith("#"):
            continue
        if _match_block_kind(stripped):
            return False
        match = re.match(
            r"(?i)UseDNS(?:\s*=\s*|\s+)(\S+)", stripped)
        if match:
            return _sshd_unquote(
                match.group(1)).lower() == "yes"
    return False


def _compression_yes_in_text(config_text: str) -> bool:
    # Compression は Match 配下では使えないため、最初の
    # Match より前の全体設定の最初の値だけを見る
    for line in config_text.splitlines():
        stripped = line.strip().lstrip("\ufeff")
        if not stripped or stripped.startswith("#"):
            continue
        if _match_block_kind(stripped):
            return False
        match = re.match(
            r"(?i)Compression(?:\s*=\s*|\s+)(\S+)", stripped)
        if match:
            return _sshd_unquote(
                match.group(1)).lower() == "yes"
    return False


def _persourcepenalties_no_in_text(config_text: str) -> bool:
    # PerSourcePenalties は Match 配下では使えないため、最初の
    # Match より前の全体設定の最初の値だけを見る
    for line in config_text.splitlines():
        stripped = line.strip().lstrip("\ufeff")
        if not stripped or stripped.startswith("#"):
            continue
        if _match_block_kind(stripped):
            return False
        match = re.match(
            r"(?i)PerSourcePenalties(?:\s*=\s*|\s+)(\S+)",
            stripped)
        if match:
            return _sshd_unquote(
                match.group(1)).lower() == "no"
    return False


def _gssapistrictacceptorcheck_no_in_text(
        config_text: str) -> bool:
    # GSSAPIStrictAcceptorCheck は Match 配下では使えない
    # ため、最初の Match より前の全体設定の最初の値だけを
    # 見る
    for line in config_text.splitlines():
        stripped = line.strip().lstrip("\ufeff")
        if not stripped or stripped.startswith("#"):
            continue
        if _match_block_kind(stripped):
            return False
        match = re.match(
            r"(?i)GSSAPIStrictAcceptorCheck"
            r"(?:\s*=\s*|\s+)(\S+)", stripped)
        if match:
            return _sshd_unquote(
                match.group(1)).lower() == "no"
    return False


def _required_rsa_size_low_in_text(config_text: str) -> bool:
    return _sshd_setting_match_in_text(
        config_text, "RequiredRSASize", _rsa_size_low)


def _rekeylimit_disabled_in_text(config_text: str) -> bool:
    return _sshd_setting_match_in_text(
        config_text, "RekeyLimit", _rekeylimit_zero)


def _acceptenv_danger_in_text(config_text: str) -> bool:
    # AcceptEnv は複数行のパターンが積み上がるため、全体・
    # Match 配下を問わず危険なパターンの行があれば所見にする
    for line in config_text.splitlines():
        stripped = line.strip().lstrip("\ufeff")
        if not stripped or stripped.startswith("#"):
            continue
        match = re.match(
            r"(?i)AcceptEnv(?:\s*=\s*|\s+)(\S.*)$", stripped)
        if match and _acceptenv_dangerous(
                " ".join(_sshd_value_tokens(match.group(1)))):
            return True
    return False


def _weak_hostbased_algos_in_text(config_text: str) -> bool:
    return _sshd_setting_match_in_text(
        config_text,
        "(?:HostbasedAcceptedAlgorithms|HostbasedKeyTypes)",
        _pubkey_algos_weak)


def _loglevel_low_in_text(config_text: str) -> bool:
    return any(_sshd_setting_is_in_text(
                   config_text, "LogLevel", v)
               for v in ("quiet", "fatal", "error"))


def _weak_crypto_labels_in_text(config_text: str) -> list:
    # 指令ごとに、全体は最初の値、Match all は全体を
    # 上書きし、条件付き Match の値はその接続で上書きする
    # (相手は返さない)
    labels = []
    for key, label in _CRYPTO_DIRECTIVES.items():
        global_value = None
        all_value = None
        match_weak = False
        block = None
        block_seen = False
        for line in config_text.splitlines():
            stripped = line.strip().lstrip("\ufeff")
            if not stripped or stripped.startswith("#"):
                continue
            kind = _match_block_kind(stripped)
            if kind:
                block = kind
                block_seen = False
                continue
            match = re.match(
                rf"(?i){label}(?:\s*=\s*|\s+)(\S+)", stripped)
            if not match:
                continue
            value = _sshd_unquote(match.group(1)).lower()
            if block is None:
                if global_value is None:
                    global_value = value
            elif not block_seen:
                block_seen = True
                if block == "all":
                    if all_value is None:
                        all_value = value
                elif all_value is None \
                        and _crypto_value_weak(key, value):
                    match_weak = True
        effective = all_value if all_value is not None \
            else global_value
        if _crypto_value_weak(key, effective) or match_weak:
            labels.append(label)
    return labels


def _sshd_finding(out: str, label: str) -> list:
    value = parse_sshd_password_auth(out)
    authmethods, _match_alone = _sshd_authmethods_in_text(out)
    match_password, _match_kbd, match_alone = \
        _match_blocks_effective(_sshd_match_blocks_in_text(out))
    weak_crypto = _weak_crypto_labels_in_text(out)
    empty_finding = (_empty_passwords_finding(
        _host_subject(label, "sshd"), _host_name(label),
        "C:\\ProgramData\\ssh\\sshd_config の "
        "PermitEmptyPasswords の yes を no に変える "
        "(全体・Match 配下とも。無ければ既定は no)。"
        "sshd サービスを再起動する")
        if _empty_passwords_yes_in_text(out) else []) + (
        _hostbased_finding(
        _host_subject(label, "sshd"), _host_name(label),
        "C:\\ProgramData\\ssh\\sshd_config の "
        "HostbasedAuthentication の yes を no に変える "
        "(全体・Match 配下とも。無ければ既定は no)。"
        "sshd サービスを再起動する")
        if _hostbased_yes_in_text(out) else []) + (
        _strictmodes_finding(
        _host_subject(label, "sshd"), _host_name(label),
        "変更前にホーム・.ssh・authorized_keys の所有者と"
        "権限を直し、C:\\ProgramData\\ssh\\sshd_config の "
        "StrictModes の no を yes に変える "
        "(全体・Match 配下とも。無ければ既定は yes)。"
        "sshd サービスを再起動する")
        if _strictmodes_no_in_text(out) else []) + (
        _rootlogin_finding(
        _host_subject(label, "sshd"), _host_name(label),
        "C:\\ProgramData\\ssh\\sshd_config の "
        "PermitRootLogin の yes を prohibit-password か no "
        "に変える (全体・Match 配下とも。無ければ既定は "
        "prohibit-password)。sshd サービスを再起動する")
        if _rootlogin_yes_in_text(out) else []) + (
        _gatewayports_finding(
        _host_subject(label, "sshd"), _host_name(label),
        "C:\\ProgramData\\ssh\\sshd_config の "
        "GatewayPorts の yes・clientspecified を no に変える "
        "(全体・Match 配下とも。無ければ既定は no)。"
        "sshd サービスを再起動する")
        if _gatewayports_open_in_text(out) else []) + (
        _permittunnel_finding(
        _host_subject(label, "sshd"), _host_name(label),
        "C:\\ProgramData\\ssh\\sshd_config の "
        "PermitTunnel の yes・ethernet・point-to-point を "
        "no に変える (全体・Match 配下とも。無ければ既定は "
        "no)。sshd サービスを再起動する")
        if _permittunnel_open_in_text(out) else []) + (
        _permituserenv_finding(
        _host_subject(label, "sshd"), _host_name(label),
        "C:\\ProgramData\\ssh\\sshd_config の "
        "PermitUserEnvironment の yes・変数名パターンを "
        "no に変える (全体・Match 配下とも。無ければ既定は "
        "no)。sshd サービスを再起動する")
        if _permituserenv_open_in_text(out) else []) + (
        _weak_pubkey_algos_finding(
        _host_subject(label, "sshd"), _host_name(label),
        "C:\\ProgramData\\ssh\\sshd_config の "
        "PubkeyAcceptedAlgorithms から ssh-rsa・ssh-dss を"
        "外す (全体・Match 配下とも。RSA鍵は rsa-sha2-256・"
        "rsa-sha2-512 で通る)。sshd サービスを再起動する")
        if _weak_pubkey_algos_in_text(out) else []) + (
        _x11forwarding_finding(
        _host_subject(label, "sshd"), _host_name(label),
        "C:\\ProgramData\\ssh\\sshd_config の "
        "X11Forwarding の yes を no に変える "
        "(全体・Match 配下とも。無ければ既定は no)。"
        "sshd サービスを再起動する")
        if _x11forwarding_yes_in_text(out) else []) + (
        _x11uselocalhost_finding(
        _host_subject(label, "sshd"), _host_name(label),
        "C:\\ProgramData\\ssh\\sshd_config の "
        "X11UseLocalhost の no を yes に変える "
        "(全体・Match 配下とも。無ければ既定は yes)。sshd "
        "サービスを再起動する")
        if _x11uselocalhost_no_in_text(out) else []) + (
        _gssapi_finding(
        _host_subject(label, "sshd"), _host_name(label),
        "C:\\ProgramData\\ssh\\sshd_config の "
        "GSSAPIAuthentication の yes を no に変える "
        "(全体・Match 配下とも。無ければ既定は no)。"
        "sshd サービスを再起動する")
        if _gssapi_yes_in_text(out) else []) + (
        _gssapikeyexchange_finding(
        _host_subject(label, "sshd"), _host_name(label),
        "C:\\ProgramData\\ssh\\sshd_config の "
        "GSSAPIKeyExchange の yes を no に変える "
        "(全体設定。無ければ既定は no)。sshd "
        "サービスを再起動する")
        if _gssapikeyexchange_yes_in_text(out) else []) + (
        _kerberos_finding(
        _host_subject(label, "sshd"), _host_name(label),
        "C:\\ProgramData\\ssh\\sshd_config の "
        "KerberosAuthentication の yes を no に変える "
        "(全体・Match 配下とも。無ければ既定は no)。"
        "sshd サービスを再起動する")
        if _kerberos_yes_in_text(out) else []) + (
        _logingrace_finding(
        _host_subject(label, "sshd"), _host_name(label),
        "C:\\ProgramData\\ssh\\sshd_config の "
        "LoginGraceTime の 0 を 120 等の有限の秒数に変える "
        "(全体・Match 配下とも。無ければ既定は 120 秒)。"
        "sshd サービスを再起動する")
        if _logingrace_zero_in_text(out) else []) + (
        _clientalive_finding(
        _host_subject(label, "sshd"), _host_name(label),
        "C:\\ProgramData\\ssh\\sshd_config の "
        "ClientAliveInterval の 0 を 300 等の有限の秒数に"
        "変える (全体・Match 配下とも)。sshd サービスを"
        "再起動する")
        if _clientalive_zero_in_text(out) else []) + (
        _tcpkeepalive_finding(
        _host_subject(label, "sshd"), _host_name(label),
        "C:\\ProgramData\\ssh\\sshd_config の "
        "TCPKeepAlive の yes を no に変える "
        "(全体・Match 配下とも。生存確認は "
        "ClientAliveInterval で行う)。sshd サービスを"
        "再起動する")
        if _tcpkeepalive_yes_in_text(out) else []) + (
        _tcpforwarding_finding(
        _host_subject(label, "sshd"), _host_name(label),
        "C:\\ProgramData\\ssh\\sshd_config の "
        "AllowTcpForwarding の yes・all・local・remote を "
        "no に変える (全体・Match 配下とも。転送が要る"
        "利用者だけ Match で絞る)。sshd サービスを再起動する")
        if _tcpforwarding_open_in_text(out) else []) + (
        _agentforwarding_finding(
        _host_subject(label, "sshd"), _host_name(label),
        "C:\\ProgramData\\ssh\\sshd_config の "
        "AllowAgentForwarding の yes を no に変える "
        "(全体・Match 配下とも。転送が要る利用者だけ "
        "Match で絞る)。sshd サービスを再起動する")
        if _agentforwarding_yes_in_text(out) else []) + (
        _permituserrc_finding(
        _host_subject(label, "sshd"), _host_name(label),
        "C:\\ProgramData\\ssh\\sshd_config の "
        "PermitUserRC の yes を no に変える "
        "(全体・Match 配下とも。rc が要る利用者だけ "
        "Match で絞る)。sshd サービスを再起動する")
        if _permituserrc_yes_in_text(out) else []) + (
        _streamlocalforwarding_finding(
        _host_subject(label, "sshd"), _host_name(label),
        "C:\\ProgramData\\ssh\\sshd_config の "
        "AllowStreamLocalForwarding の yes・all・local・"
        "remote を no に変える (全体・Match 配下とも。"
        "転送が要る利用者だけ Match で絞る)。sshd "
        "サービスを再起動する")
        if _streamlocalforwarding_open_in_text(out) else []) + (
        _ignorerhosts_finding(
        _host_subject(label, "sshd"), _host_name(label),
        "C:\\ProgramData\\ssh\\sshd_config の "
        "IgnoreRhosts の no を yes に変える "
        "(全体・Match 配下とも。無ければ既定は yes)。"
        "sshd サービスを再起動する")
        if _ignorerhosts_no_in_text(out) else []) + (
        _hostbasedpacketname_finding(
        _host_subject(label, "sshd"), _host_name(label),
        "C:\\ProgramData\\ssh\\sshd_config の "
        "HostbasedUsesNameFromPacketOnly の yes を no に"
        "変える (全体・Match 配下とも。無ければ既定は "
        "no)。sshd サービスを再起動する")
        if _hostbasedpacketname_yes_in_text(out) else []) + (
        _maxauthtries_finding(
        _host_subject(label, "sshd"), _host_name(label),
        "C:\\ProgramData\\ssh\\sshd_config の "
        "MaxAuthTries の 7 以上を 6 以下に変える "
        "(全体・Match 配下とも。無ければ既定は 6)。"
        "sshd サービスを再起動する")
        if _maxauthtries_high_in_text(out) else []) + (
        _maxsessions_finding(
        _host_subject(label, "sshd"), _host_name(label),
        "C:\\ProgramData\\ssh\\sshd_config の "
        "MaxSessions の 11 以上を 10 以下に変える "
        "(全体・Match 配下とも。無ければ既定は 10)。sshd "
        "サービスを再起動する")
        if _maxsessions_high_in_text(out) else []) + (
        _clientalivecount_finding(
        _host_subject(label, "sshd"), _host_name(label),
        "C:\\ProgramData\\ssh\\sshd_config の "
        "ClientAliveCountMax の 4 以上を 3 以下に変える "
        "(全体・Match 配下とも。無ければ既定は 3)。sshd "
        "サービスを再起動する")
        if _clientalivecount_high_in_text(out) else []) + (
        _printlastlog_finding(
        _host_subject(label, "sshd"), _host_name(label),
        "C:\\ProgramData\\ssh\\sshd_config の "
        "PrintLastLog の no を yes に変える "
        "(全体・Match 配下とも。無ければ既定は yes)。sshd "
        "サービスを再起動する")
        if _printlastlog_no_in_text(out) else []) + (
        _permittty_finding(
        _host_subject(label, "sshd"), _host_name(label),
        "C:\\ProgramData\\ssh\\sshd_config の "
        "PermitTTY の yes を no に変える "
        "(全体・Match 配下とも。対話シェルが要る利用者"
        "だけ Match で yes に戻す)。sshd サービスを再起動する")
        if _permittty_yes_in_text(out) else []) + (
        _streamlocalbindmask_finding(
        _host_subject(label, "sshd"), _host_name(label),
        "C:\\ProgramData\\ssh\\sshd_config の "
        "StreamLocalBindMask を 0177 に変える "
        "(全体・Match 配下とも。無ければ既定は 0177)。"
        "sshd サービスを再起動する")
        if _streamlocalbindmask_loose_in_text(out) else []) + (
        _streamlocalbindunlink_finding(
        _host_subject(label, "sshd"), _host_name(label),
        "C:\\ProgramData\\ssh\\sshd_config の "
        "StreamLocalBindUnlink の yes を no に変える "
        "(全体・Match 配下とも。無ければ既定は no)。sshd "
        "サービスを再起動する")
        if _streamlocalbindunlink_yes_in_text(out) else []) + (
        _maxstartups_finding(
        _host_subject(label, "sshd"), _host_name(label),
        "C:\\ProgramData\\ssh\\sshd_config の "
        "MaxStartups の開始値 11 以上・上限 101 以上を "
        "10:30:100 以下に変える (全体設定のみ。無ければ"
        "既定は 10:30:100)。sshd サービスを再起動する")
        if _maxstartups_loose_in_text(out) else []) + (
        _weak_ca_sig_algos_finding(
        _host_subject(label, "sshd"), _host_name(label),
        "C:\\ProgramData\\ssh\\sshd_config の "
        "CASignatureAlgorithms から ssh-rsa・ssh-dss を"
        "外す (全体・Match 配下とも。RSAのCAは "
        "rsa-sha2-256・rsa-sha2-512 で通る)。sshd "
        "サービスを再起動する")
        if _weak_ca_sig_algos_in_text(out) else []) + (
        _usedns_finding(
        _host_subject(label, "sshd"), _host_name(label),
        "C:\\ProgramData\\ssh\\sshd_config の "
        "UseDNS の yes を no に変える (全体設定のみ。"
        "無ければ既定は no)。sshd サービスを再起動する")
        if _usedns_yes_in_text(out) else []) + (
        _compression_finding(
        _host_subject(label, "sshd"), _host_name(label),
        "C:\\ProgramData\\ssh\\sshd_config の "
        "Compression の yes を delayed か no に変える "
        "(全体設定のみ。無ければ既定は delayed)。sshd "
        "サービスを再起動する")
        if _compression_yes_in_text(out) else []) + (
        _persourcepenalties_finding(
        _host_subject(label, "sshd"), _host_name(label),
        "C:\\ProgramData\\ssh\\sshd_config の "
        "PerSourcePenalties の no を yes に変える "
        "(全体設定のみ。無ければ既定は yes)。sshd "
        "サービスを再起動する")
        if _persourcepenalties_no_in_text(out) else []) + (
        _gssapistrictacceptorcheck_finding(
        _host_subject(label, "sshd"), _host_name(label),
        "C:\\ProgramData\\ssh\\sshd_config の "
        "GSSAPIStrictAcceptorCheck の no を yes に変える "
        "(全体設定のみ。無ければ既定は yes)。sshd "
        "サービスを再起動する")
        if _gssapistrictacceptorcheck_no_in_text(out)
        else []) + (
        _required_rsa_size_finding(
        _host_subject(label, "sshd"), _host_name(label),
        "C:\\ProgramData\\ssh\\sshd_config の "
        "RequiredRSASize を 2048 以上に変える "
        "(全体・Match 配下とも。2048 未満の RSA 鍵は"
        "作り直す)。sshd サービスを再起動する")
        if _required_rsa_size_low_in_text(out) else []) + (
        _rekeylimit_finding(
        _host_subject(label, "sshd"), _host_name(label),
        "C:\\ProgramData\\ssh\\sshd_config の "
        "RekeyLimit の 0 を default か正の量に変える "
        "(全体・Match 配下とも。無ければ既定の上限で"
        "再交換される)。sshd サービスを再起動する")
        if _rekeylimit_disabled_in_text(out) else []) + (
        _acceptenv_finding(
        _host_subject(label, "sshd"), _host_name(label),
        "C:\\ProgramData\\ssh\\sshd_config の AcceptEnv から "
        "* と LD_・DYLD_ に当たるパターンを外し、必要な"
        "変数名だけに絞る (複数行とも。無ければ既定は"
        "受け入れなし)。sshd サービスを再起動する")
        if _acceptenv_danger_in_text(out) else []) + (
        _weak_hostbased_algos_finding(
        _host_subject(label, "sshd"), _host_name(label),
        "C:\\ProgramData\\ssh\\sshd_config の "
        "HostbasedAcceptedAlgorithms から ssh-rsa・ssh-dss を"
        "外す (全体・Match 配下とも。RSAのホスト鍵は "
        "rsa-sha2-256・rsa-sha2-512 で通る)。sshd "
        "サービスを再起動する")
        if _weak_hostbased_algos_in_text(out) else []) + (
        _loglevel_finding(
        _host_subject(label, "sshd"), _host_name(label),
        "C:\\ProgramData\\ssh\\sshd_config の "
        "LogLevel の QUIET・FATAL・ERROR を INFO 以上に"
        "変える (全体・Match 配下とも。無ければ既定は "
        "INFO)。sshd サービスを再起動する")
        if _loglevel_low_in_text(out) else []) + (
        _weak_crypto_finding(
        _host_subject(label, "sshd"), _host_name(label),
        "C:\\ProgramData\\ssh\\sshd_config の "
        "Ciphers・MACs・KexAlgorithms・"
        "HostKeyAlgorithms から弱い方式 (CBC・arcfour・"
        "hmac-md5・hmac-sha1・group1/group14-sha1・"
        "ssh-rsa・ssh-dss 等) を外す。"
        "無ければ既定の強い方式だけが有効。"
        "sshd サービスを再起動する", weak_crypto)
        if weak_crypto else [])
    if authmethods is not None and not \
            _authmethods_password_alone(authmethods):
        # 鍵必須等に絞られていればパスワード単独では入れない。
        # Match 配下で単独に戻る場合だけ所見にする
        # 全体が no でも Match 配下で有効化されていれば通る
        if match_alone & {"password", "any"} and (value != "no" or
                match_password):
            return [Finding(
                rule_id="R-ORINA-SSH-PASSWORD",
                subject=_host_subject(label, "sshd"),
                summary=f"{_host_name(label)}のSSHは全体では"
                        "AuthenticationMethods で絞られていても、"
                        "Match 条件に合う接続ではパスワード"
                        "単独で認証が通る",
                proposal="C:\\ProgramData\\ssh\\sshd_config の "
                         "Match 配下の AuthenticationMethods "
                         "からパスワード単独の代替案を外すか、"
                         "その Match ブロックを外す。sshd "
                         "サービスを再起動する",
                rollback="変えた行を元に戻して sshd を再起動する")] + empty_finding
        return empty_finding
    if value == "no" and match_password:
        return [Finding(
            rule_id="R-ORINA-SSH-PASSWORD",
            subject=_host_subject(label, "sshd"),
            summary=f"{_host_name(label)}のSSHは全体では"
                    "パスワード認証が無効でも、Match 条件に"
                    "合う接続ではパスワード認証が有効",
            proposal="C:\\ProgramData\\ssh\\sshd_config の "
                     "Match 配下の PasswordAuthentication の "
                     "yes を no に変えるか、その Match "
                     "ブロックを外す。sshd サービスを再起動"
                     "する。鍵認証で入れることを先に確認する",
            rollback="変えた行を元に戻して sshd を再起動する")] + empty_finding
    if value == "no":
        return empty_finding
    return [Finding(
        rule_id="R-ORINA-SSH-PASSWORD",
        subject=_host_subject(label, "sshd"),
        summary=f"{_host_name(label)}のSSHでパスワード認証が"
                + ("明示的に有効" if value == "yes"
                   else "既定のまま有効"),
        proposal="C:\\ProgramData\\ssh\\sshd_config の最初の "
                 "PasswordAuthentication 設定を no に変える "
                 "(無ければ Include や Match より前に追加する。"
                 "末尾への追加は先行設定に負けて効かない)。"
                 "sshd サービスを再起動する。鍵認証で入れることを"
                 "先に確認する",
        rollback="変えた行を元に戻して sshd を再起動する")] + empty_finding


def check_windows_sshd(target: str, *, known_hosts: str = "",
                       proxy_command: str = "", identity: str = "",
                       label: str = "windows",
                       expected_offline: bool = False,
                       run=_run) -> list:
    host = WindowsHost(label, target, known_hosts, proxy_command,
                       identity, expected_offline)
    cmd = _ssh_cmd(target, _WINDOWS_CONFIG_REMOTE,
                   known_hosts=known_hosts,
                   proxy_command=proxy_command, identity=identity)
    code, out = run(cmd, timeout=60)
    if code != 0:
        # 到達不能を「異常なし」と扱わない
        return [_unreachable_finding(host)]
    return _sshd_finding(out, label)


APT_LISTS_MAX_AGE_DAYS = 14
# apt UPDATE-UNKNOWN の原因分類。command-failed だけが取得失敗で、
# lists-missing / lists-stale は apt 自体は成功して一覧の状態が
# 分かったものなので取得失敗には数えない
APT_UNKNOWN_CAUSES = ("command-failed", "lists-missing", "lists-stale",
                      "update-in-progress")
APT_ACQUISITION_FAILURE_CAUSES = frozenset({"command-failed"})


def parse_apt_upgradable(text: str) -> tuple:
    """apt list --upgradable の出力から (総数, セキュリティ数) を数える。

    パッケージ名は台帳へ残さないため件数だけを返す。
    """
    total = security = 0
    for line in text.splitlines():
        # 括弧書き ([upgradable from: ...]) はロケールで訳される。
        # 英語の文言を必須にすると、日本語ロケールの機体では
        # 未適用の更新があっても0件となり、一覧が新しければ
        # 所見なしで沈黙する。括弧とコロンの形だけを見る
        match = re.match(r"^[^/\s]+/(\S+)\s+\S+\s+\S+\s+"
                         r"\[[^\]]*:\s*[^\]]+\]", line.strip())
        if not match:
            continue
        total += 1
        if "-security" in match.group(1):
            security += 1
    return total, security


def _apt_output_recognized(text: str) -> bool:
    for line in text.splitlines():
        stripped = line.strip()
        if "..." in stripped or "…" in stripped:
            return True
    return parse_apt_upgradable(text)[0] > 0


def _apt_lists_mtime(lists_dir="/var/lib/apt/lists"):
    # lock は一覧ではなく、更新時刻だけ新しいと一覧が無いのに
    # 鮮度があるように見える。空ファイルも一覧として数えない
    # (2026-12-13 03:30巡回: 一覧が消え lock だけ新しい状態で
    # 未適用150件の所見も lists-missing も出ず沈黙した)。
    try:
        mtimes = []
        for name in os.listdir(lists_dir):
            if name == "lock":
                continue
            path = os.path.join(lists_dir, name)
            if os.path.isfile(path) and os.path.getsize(path) > 0:
                mtimes.append(os.path.getmtime(path))
    except OSError:
        return None
    return max(mtimes) if mtimes else None


def _apt_update_in_progress(lists_dir="/var/lib/apt/lists"):
    # apt update 実行中は一覧が partial/ へ書かれ、本体側には
    # まだ現れない。partial の更新時刻はサーバー側の時刻が
    # 保持されて使えないため、一覧 lock の保持で見る
    # (2026-12-13 07:30巡回: VM側の apt-get update 実行中に
    # 当たり、一覧が無いわけではないのに lists-missing となり
    # 「一覧を取り直す承認」が提示前提へ戻った。実測では
    # lists/lock の POSIX lock が保持されていた)。
    # 共有 lock を一瞬だけ試す読み取りで、状態は変えない。
    # 開けない環境では判定できないため False に倒す
    try:
        import fcntl
    except ImportError:
        return False
    # lock が FIFO・デバイスへ差し替わっていると素の open は
    # 書き手待ちで止まり巡回が戻らない (合成で実測: 3秒で
    # 戻らない)。止まらない開き方で開き、通常ファイルで
    # なければ判定できないとして False に倒す
    try:
        fd = os.open(os.path.join(lists_dir, "lock"),
                     os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
                     | getattr(os, "O_CLOEXEC", 0))
    except OSError:
        return False
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return False
        fcntl.lockf(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
    except BlockingIOError:
        return True
    except OSError:
        return False
    else:
        fcntl.lockf(fd, fcntl.LOCK_UN)
        return False
    finally:
        os.close(fd)


def check_apt_updates(run=_run, exists=os.path.exists,
                      lists_mtime="auto", update_in_progress="auto",
                      now=None) -> list:
    """apt の更新状態を読み取りだけで検出する。

    apt update (一覧の取得) や upgrade はしない。手元の一覧が
    古い・無い間は「更新0件」を最新と扱わず unknown にする。
    """
    findings = []
    if exists("/var/run/reboot-required"):
        findings.append(Finding(
            rule_id="R-ORINA-REBOOT-REQUIRED",
            subject="local:reboot",
            summary="この機体は更新の適用に再起動待ち",
            proposal="作業の区切りで再起動し、次回巡回で"
                     "再起動待ちが消えたか確かめる",
            rollback="再起動自体は戻せないため実施時刻を本人が決める"))
    code, out = run(["apt", "list", "--upgradable"])
    if code != 0:
        findings.append(Finding(
            rule_id="R-ORINA-UPDATE-UNKNOWN",
            subject="local:apt",
            summary="apt の更新状態を確認できなかった",
            proposal="apt list --upgradable が通る状態か手元で確かめる",
            rollback="確認だけなので戻しは不要",
            cause="command-failed"))
        return findings
    total, security = parse_apt_upgradable(out)
    if not total and not _apt_output_recognized(out):
        # 終了コード0でも空・読めない出力を「更新0件」と同じ空へ
        # 寄せると、一覧が新しければ測れていないのに沈黙する。
        # 本当に0件でも見出し行 (Listing... 等、ロケールで訳され
        # ても省略記号は残る) は出るため、見出し か 更新行が
        # 読めた場合だけ確認できたことにする
        findings.append(Finding(
            rule_id="R-ORINA-UPDATE-UNKNOWN",
            subject="local:apt",
            summary="apt の更新状態を確認できなかった",
            proposal="apt list --upgradable が通る状態か手元で確かめる",
            rollback="確認だけなので戻しは不要",
            cause="command-failed"))
        return findings
    if total:
        findings.append(Finding(
            rule_id="R-ORINA-UPDATES-PENDING",
            subject="local:apt",
            summary=f"未適用の更新が{total}件ある"
                    f" (うちセキュリティ{security}件)",
            proposal="承認後に apt upgrade を実施し、次回巡回で"
                     "件数が減ったか確かめる",
            rollback="更新は原則戻せないため、実施前に"
                     "対象一覧を本人が確認する",
            count=total))
        return findings
    mtime = _apt_lists_mtime() if lists_mtime == "auto" else lists_mtime
    current = time.time() if now is None else now
    age_days = None if mtime is None else (current - mtime) / 86400
    if age_days is None or age_days > APT_LISTS_MAX_AGE_DAYS:
        in_progress = (_apt_update_in_progress()
                       if update_in_progress == "auto"
                       else update_in_progress)
        if in_progress:
            findings.append(Finding(
                rule_id="R-ORINA-UPDATE-UNKNOWN",
                subject="local:apt",
                summary="apt の一覧を取得中らしく更新状態を"
                        "まだ確定できない",
                proposal="一覧を取り直す承認は出さず、次回巡回で"
                         "取得が終わった一覧の件数を見る",
                rollback="確認だけなので戻しは不要",
                cause="update-in-progress"))
            return findings
        findings.append(Finding(
            rule_id="R-ORINA-UPDATE-UNKNOWN",
            subject="local:apt",
            summary="更新は0件だが apt の一覧が"
                    + ("無い" if age_days is None
                       else f"{int(age_days)}日前のもの")
                    + "ため最新とは言えない",
            proposal="承認後に apt update で一覧を取り直して"
                     "再巡回する",
            rollback="一覧の取得だけなら戻しは不要",
            cause=("lists-missing" if age_days is None
                   else "lists-stale")))
    return findings


# Online=$false でキャッシュ済み情報だけを読み、更新サーバーへ
# 問い合わせない。出すのは件数と再起動待ちの有無だけ。
_WINDOWS_UPDATE_REMOTE = (
    "[Console]::OutputEncoding=[Text.Encoding]::UTF8; "
    "$reboot = (Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\"
    "CurrentVersion\\WindowsUpdate\\Auto Update\\RebootRequired') "
    "-or (Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\"
    "CurrentVersion\\Component Based Servicing\\RebootPending'); "
    "$session = New-Object -ComObject Microsoft.Update.Session; "
    "$searcher = $session.CreateUpdateSearcher(); "
    "$searcher.Online = $false; "
    "$result = $searcher.Search('IsInstalled=0 and IsHidden=0'); "
    "Write-Output ('PENDING=' + $result.Updates.Count); "
    "Write-Output ('REBOOT=' + [int]$reboot)")


def parse_windows_update_status(text: str):
    """PENDING=n / REBOOT=0|1 の2行だけを受け付ける。無ければ None。"""
    pending = reboot = None
    for line in text.splitlines():
        match = re.match(r"^(PENDING|REBOOT)=(\d+)$", line.strip())
        if not match:
            continue
        if match.group(1) == "PENDING":
            pending = int(match.group(2))
        else:
            reboot = int(match.group(2))
    if pending is None or reboot not in (0, 1):
        return None
    return pending, bool(reboot)


def check_windows_updates(target: str, *, known_hosts: str = "",
                          proxy_command: str = "", identity: str = "",
                          label: str = "windows",
                          run=_run) -> list:
    WindowsHost(label, target, known_hosts, proxy_command, identity)
    cmd = _ssh_cmd(target, _WINDOWS_UPDATE_REMOTE,
                   known_hosts=known_hosts,
                   proxy_command=proxy_command, identity=identity)
    code, out = run(cmd, timeout=120)
    status = parse_windows_update_status(out) if code == 0 else None
    if status is None:
        return [Finding(
            rule_id="R-ORINA-UPDATE-UNKNOWN",
            subject=_host_subject(label, "update"),
            summary=f"{_host_name(label)}の Windows Update の"
                    "状態を確認できなかった",
            proposal="Windows機で更新状態を手元で確かめる",
            rollback="確認だけなので戻しは不要")]
    pending, reboot = status
    findings = []
    if pending:
        findings.append(Finding(
            rule_id="R-ORINA-UPDATES-PENDING",
            subject=_host_subject(label, "update"),
            summary=f"{_host_name(label)}の Windows Update の"
                    f"未適用が{pending}件ある"
                    " (キャッシュ済み情報)",
            proposal="承認後に Windows Update を実施し、"
                     "次回巡回で件数が減ったか確かめる",
            rollback="更新は原則戻せないため、実施前に"
                     "対象を本人が確認する",
            count=pending))
    if reboot:
        findings.append(Finding(
            rule_id="R-ORINA-REBOOT-REQUIRED",
            subject=_host_subject(label, "reboot"),
            summary=f"{_host_name(label)}は更新の適用に再起動待ち",
            proposal="作業の区切りで再起動し、次回巡回で"
                     "再起動待ちが消えたか確かめる",
            rollback="再起動自体は戻せないため実施時刻を本人が決める"))
    return findings


def check_local_windows_updates(run=_run) -> list:
    """Windows単体の更新状態をキャッシュ済み情報だけで読む。

    apt は Windows に無く、apt-updates をそのまま回すと毎回
    「確認できなかった」所見になる。SSH経由の Windows機確認と
    同じ読み取りをローカルの PowerShell で行い、更新サーバーへは
    問い合わせない (Online=$false)。
    """
    code, out = run(["powershell", "-NoProfile", "-NonInteractive",
                     "-Command", _WINDOWS_UPDATE_REMOTE], timeout=120)
    status = parse_windows_update_status(out) if code == 0 else None
    if status is None:
        return [Finding(
            rule_id="R-ORINA-UPDATE-UNKNOWN",
            subject="local:update",
            summary="Windows Update の状態を確認できなかった",
            proposal="Windows Update の状態を手元で確かめる",
            rollback="確認だけなので戻しは不要",
            cause="command-failed")]
    pending, reboot = status
    findings = []
    if pending:
        findings.append(Finding(
            rule_id="R-ORINA-UPDATES-PENDING",
            subject="local:update",
            summary=f"Windows Update の未適用が{pending}件ある"
                    " (キャッシュ済み情報)",
            proposal="承認後に Windows Update を実施し、"
                     "次回巡回で件数が減ったか確かめる",
            rollback="更新は原則戻せないため、実施前に"
                     "対象を本人が確認する",
            count=pending))
    if reboot:
        findings.append(Finding(
            rule_id="R-ORINA-REBOOT-REQUIRED",
            subject="local:reboot",
            summary="この機体は更新の適用に再起動待ち",
            proposal="作業の区切りで再起動し、次回巡回で"
                     "再起動待ちが消えたか確かめる",
            rollback="再起動自体は戻せないため実施時刻を本人が決める"))
    return findings


TAILNET_EXPOSURE_CATEGORIES = (
    "shared", "exit_option", "exit_in_use", "subnet_router")
_TAILNET_EXPOSURE_LABELS = {
    "shared": "共有端末",
    "exit_option": "出口ノード候補",
    "exit_in_use": "使用中の出口ノード",
    "subnet_router": "サブネット経路を広告する端末",
}
_TAILNET_EXPOSURE_FLAGS = {
    "shared": "ShareeNode",
    "exit_option": "ExitNodeOption",
    "exit_in_use": "ExitNode",
}


def _tailnet_peer_hash(ident: str) -> str:
    return hashlib.sha256(
        f"orina-tailnet-peer|{ident.strip()}".encode()).hexdigest()


def _parse_tailnet_payload(text: str):
    try:
        payload = json.loads(text)
    except (ValueError, TypeError):
        return None
    if not isinstance(payload, dict):
        return None
    if payload.get("BackendState", "Running") != "Running":
        return None
    if not isinstance(payload.get("Peer"), dict):
        return None
    return payload


def parse_tailnet_peers(text: str):
    """tailscale status --json から端末識別子のハッシュ集合を作る。

    ホスト名・IP・ユーザー名・生の識別子は返さない。形式が
    想定と違う場合は一部だけを数えず None (確認不能) を返す。
    """
    payload = _parse_tailnet_payload(text)
    if payload is None:
        return None
    hashes = set()
    for peer in payload["Peer"].values():
        if not isinstance(peer, dict):
            return None
        ident = peer.get("ID") or peer.get("PublicKey")
        if not isinstance(ident, str) or not ident.strip():
            return None
        hashes.add(_tailnet_peer_hash(ident))
    return hashes


def _plain_address_list(text: str) -> bool:
    """カンマ区切りが全てIPアドレスなら True (値は返さない)。"""
    parts = [part.strip() for part in text.split(",")]
    if not parts or any(not part for part in parts):
        return False
    for part in parts:
        try:
            ipaddress.ip_address(part)
        except ValueError:
            return False
    return True


def parse_tailnet_plain_peers(text: str):
    """`tailscale status` の表示形式から端末名のハッシュ集合を作る。

    `--json` を受け付けないクライアント向けの読み取り経路。
    形式は Connected の1行目、案内文の後に
    ``login server: ...`` と自機アドレス行が続き、
    ピアは ``名前<TAB>アドレス, アドレス`` の行で並ぶ形だけを
    受ける。名前・アドレスは返さず、名前空間を分けたハッシュ
    だけを返す。共有・出口ノード・経路広告はこの形式では
    観測できないため、ここでは扱わない (0件とは言わない)。
    想定と違う行が1つでもあれば一部だけを数えず None
    (確認不能) を返す。経路広告など未知の行が増えた場合も
    確認不能として出る。
    """
    if not isinstance(text, str):
        return None
    lines = text.splitlines()
    if not lines or lines[0].strip() != "Connected":
        return None
    marker = None
    for i, line in enumerate(lines[1:], start=1):
        if line.startswith("login server:"):
            marker = i
            break
    if marker is None or marker + 1 >= len(lines):
        return None
    rest = [line for line in lines[marker + 1:] if line.strip()]
    # 自機アドレス行 (タブなし・アドレスだけ) を読み飛ばす。
    # 自機アドレスが1行も無い形は想定と違うため確認不能にする
    self_addresses = 0
    while rest and "\t" not in rest[0] \
            and _plain_address_list(rest[0].strip()):
        rest.pop(0)
        self_addresses += 1
    if not self_addresses:
        return None
    hashes = set()
    names = set()
    for line in rest:
        name, sep, addresses = line.partition("\t")
        name = name.strip()
        if (not sep or not name
                or any(c.isspace() for c in name)
                or name in names
                or not _plain_address_list(addresses.strip())):
            return None
        names.add(name)
        hashes.add(_tailnet_peer_hash(f"plain-name|{name}"))
    return hashes


def parse_tailnet_exposure(text: str):
    """到達範囲を広げる属性を分類ごとのハッシュ集合で返す。

    共有端末 (他tailnetから共有された端末)・出口ノード候補・
    使用中の出口ノード・サブネット経路 (PrimaryRoutes) を広告
    する端末が対象。自機 (Self) の広告も含める。経路文字列・
    ホスト名・IPは返さない。属性の型が想定と違う場合は一部
    だけを数えず None (確認不能) を返す。属性が無い旧形式は
    その分類なしとして扱う。
    """
    payload = _parse_tailnet_payload(text)
    if payload is None:
        return None
    nodes = list(payload["Peer"].values())
    self_node = payload.get("Self")
    if self_node is not None:
        if not isinstance(self_node, dict):
            return None
        nodes.append(self_node)
    exposure = {cat: set() for cat in TAILNET_EXPOSURE_CATEGORIES}
    for node in nodes:
        if not isinstance(node, dict):
            return None
        ident = node.get("ID") or node.get("PublicKey")
        if node is self_node and not (
                isinstance(ident, str) and ident.strip()):
            ident = "self"
        if not isinstance(ident, str) or not ident.strip():
            return None
        digest = _tailnet_peer_hash(ident)
        for cat, flag in _TAILNET_EXPOSURE_FLAGS.items():
            value = node.get(flag, False)
            if not isinstance(value, bool):
                return None
            if value:
                exposure[cat].add(digest)
        routes = node.get("PrimaryRoutes", [])
        if (not isinstance(routes, list)
                or any(not isinstance(r, str) for r in routes)):
            return None
        if routes:
            exposure["subnet_router"].add(digest)
    return exposure


def _valid_hash_list(hashes) -> bool:
    return (isinstance(hashes, list)
            and all(isinstance(h, str)
                    and re.fullmatch(r"[0-9a-f]{64}", h)
                    for h in hashes)
            and len(set(hashes)) == len(hashes))


def _load_tailnet_state(path: str):
    """(端末ハッシュ, 到達範囲 or None, 状態, 読み取り形式) を返す。

    状態は ok/missing/corrupt。version 1 (端末だけ) は到達範囲
    のベースラインが無いものとして None を返し、黙って現在の
    到達範囲を受け入れない。version 3 は読み取り形式
    (json/plain) を持ち、plain では到達範囲を観測できないため
    exposure は None でなければならない。形式が違うベース
    ライン同士は識別子の作り方が違うため比べない。

    読みは guardian._load_json_store (O_NONBLOCK＋通常ファイル
    確認＋上限つき) を使う。素の open は FIFO へ差し替えられ
    ると書き手待ちで巡回が止まり、壊れたリンクは exists が
    False になって missing に化け、変化を比べずに現在の構成
    を新しいベースラインとして黙って受け入れてしまうため、
    どちらも corrupt として確認不能の所見に残す。
    """
    try:
        payload = guardian._load_json_store(
            path, "tailnet状態ファイルが壊れている")
        if payload is guardian._MISSING:
            return None, None, "missing", ""
        hashes = payload["peer_hashes"]
        if not _valid_hash_list(hashes):
            return None, None, "corrupt", ""
        if payload.get("version") == 1:
            return set(hashes), None, "ok", "json"
        if payload.get("version") == 2:
            source = "json"
        elif payload.get("version") == 3:
            source = payload.get("source")
            if source not in ("json", "plain"):
                return None, None, "corrupt", ""
        else:
            return None, None, "corrupt", ""
        raw = payload["exposure"]
        if raw is None:
            if source != "plain":
                return None, None, "corrupt", ""
            return set(hashes), None, "ok", source
        if (source == "plain"
                or not isinstance(raw, dict)
                or set(raw) != set(TAILNET_EXPOSURE_CATEGORIES)
                or any(not _valid_hash_list(raw[cat])
                       for cat in TAILNET_EXPOSURE_CATEGORIES)):
            return None, None, "corrupt", ""
        exposure = {cat: set(raw[cat])
                    for cat in TAILNET_EXPOSURE_CATEGORIES}
    except (OSError, ValueError, KeyError, TypeError):
        return None, None, "corrupt", ""
    return set(hashes), exposure, "ok", source


def _open_exclusive_tmp(path: str):
    """保存先の隣に推測できない名で一時ファイルを排他作成する。

    一時名が固定 (保存先 + ".tmp") だと、先回りで置かれた
    symlink への書き込みで台帳等の別ファイルが上書きされ、
    os.replace で状態ファイル自体がその symlink に化ける。
    排他作成でも固定名は先置きで保存自体を止められる。
    既にあるものは開かず、保存先は例外文に出さない
    (guardian・audit_store 等と同じ形)。
    """
    for _ in range(8):
        candidate = f"{path}.{secrets.token_hex(8)}.tmp"
        try:
            fd = os.open(candidate,
                         os.O_WRONLY | os.O_CREAT | os.O_EXCL
                         | getattr(os, "O_NOFOLLOW", 0), 0o600)
        except FileExistsError:
            continue
        return candidate, fd
    raise OSError("orina_patrol 一時ファイルを作成できない")


def _write_tailnet_state(path: str, hashes, exposure,
                         source: str = "json") -> bool:
    """ハッシュだけを0600で原子的に書く。失敗したら False。"""
    tmp = None
    try:
        os.makedirs(os.path.dirname(os.path.abspath(path)),
                    exist_ok=True)
        tmp, fd = _open_exclusive_tmp(path)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump({
                "version": 3,
                "source": source,
                "peer_hashes": sorted(hashes),
                "exposure": None if exposure is None else {
                    cat: sorted(exposure[cat])
                    for cat in TAILNET_EXPOSURE_CATEGORIES},
            }, f)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        os.chmod(path, 0o600)
        # 本体の fsync と os.replace だけでは差し替え後の
        # ディレクトリ登録が停電・クラッシュで旧状態へ戻り、
        # 受け入れ済みの接続元が再び新規として通知されたり、
        # 新しいベースラインが消えて変化を見逃したりしうる。
        # 親ディレクトリも固定してから保存完了とし、固定に
        # 失敗したら成功にしない (差し替え自体は済んでいる
        # ため新しい状態は残る)。
        parent = os.path.dirname(os.path.abspath(path))
        ledger.fsync_directory(parent)
    except OSError:
        if tmp is not None:
            try:
                os.unlink(tmp)
            except OSError:
                pass
        return False
    return True


def _tailnet_unknown(summary: str) -> list:
    return [Finding(
        rule_id="R-ORINA-TAILNET-UNKNOWN",
        subject="tailnet:peers",
        summary=summary,
        proposal="tailscale status が通る状態か手元で確かめる。"
                 "状態ファイルが壊れている場合は中身を確認してから"
                 "作り直す",
        rollback="確認だけなので戻しは不要。"
                 "壊れた状態ファイルは上書きしていない")]


def _tailnet_exposure_finding(current, baseline) -> list:
    """到達範囲の変化を分類と件数だけで所見にする。"""
    if baseline is None:
        present = [(cat, len(current[cat]))
                   for cat in TAILNET_EXPOSURE_CATEGORIES
                   if current[cat]]
        detail = ("、".join(
            f"{_TAILNET_EXPOSURE_LABELS[cat]}{n}件"
            for cat, n in present) or "該当なし")
        return [Finding(
            rule_id="R-ORINA-TAILNET-EXPOSURE",
            subject="tailnet:exposure",
            summary="tailnet到達範囲のベースラインがまだ無い"
                    f" (現在: {detail})",
            proposal="管理画面で共有・出口ノード・サブネット経路の"
                     "承認が意図どおりか確かめる。意図どおりなら "
                     "--accept-tailnet-changes で現在の到達範囲を"
                     "ベースラインとして受け入れる。覚えがなければ"
                     "承認後に共有・経路承認・ACLを取り消す",
            rollback="受け入れを取り消す場合は状態ファイルを"
                     "以前の内容へ戻す。共有や経路の取り消しは"
                     "再共有・再承認で戻せる",
            count=sum(n for _cat, n in present) or 1)]
    changes = []
    total = 0
    for cat in TAILNET_EXPOSURE_CATEGORIES:
        added = len(current[cat] - baseline[cat])
        removed = len(baseline[cat] - current[cat])
        if added or removed:
            changes.append(
                f"{_TAILNET_EXPOSURE_LABELS[cat]}"
                f" 増{added}件・減{removed}件")
            total += added + removed
    if not changes:
        return []
    return [Finding(
        rule_id="R-ORINA-TAILNET-EXPOSURE",
        subject="tailnet:exposure",
        summary="tailnetの到達範囲が変わった ("
                + "、".join(changes) + ")",
        proposal="管理画面で共有・出口ノード・サブネット経路の"
                 "変更が自分の操作か確かめる。覚えがなければ"
                 "承認後に共有・経路承認・ACLを取り消し、"
                 "端末の鍵やセッションを見直す。意図した変更なら "
                 "--accept-tailnet-changes で受け入れる",
        rollback="受け入れを取り消す場合は状態ファイルを"
                 "以前の内容へ戻す。共有や経路の取り消しは"
                 "再共有・再承認で戻せる",
        count=total)]


def check_tailnet(state_path: str, run=_run,
                  accept_changes: bool = False) -> list:
    """tailnet端末と到達範囲の変化をベースラインと比べて検出する。

    読み取りのみ (tailscale status)。端末の新規参加・消滅に
    加え、共有端末・出口ノード・サブネット経路の増減も見る。
    `--json` が使えないクライアント (終了コード非0) では表示
    形式を読む経路へ落ち、端末の増減だけを見る。その形式では
    到達範囲を観測できないため0件とは扱わない。JSONが返った
    のに形が崩れている場合は表示形式へ落とさず確認不能に
    する。オフラインの端末は一覧に残るため消滅とは扱わない。
    変化は本人が確認して accept_changes で受け入れるまで
    ベースラインへ取り込まず、次回巡回でも所見として残る。
    読み取り形式がベースラインと違う場合も、識別子の作り方
    が違うため増減とは扱わず、確認して受け入れるまで
    確認不能の所見を残す。初回だけ現在の構成をベースライン
    として記録する。ACL・共有・経路承認の変更は行わない
    (承認後の対処)。
    """
    code, out = run(["tailscale", "status", "--json"])
    source = "json"
    current = parse_tailnet_peers(out) if code == 0 else None
    exposure = parse_tailnet_exposure(out) if code == 0 else None
    if code != 0:
        plain_code, plain_out = run(["tailscale", "status"])
        if plain_code == 0:
            current = parse_tailnet_plain_peers(plain_out)
            if current is not None:
                source = "plain"
                exposure = None
    if current is None or (source == "json" and exposure is None):
        return _tailnet_unknown("tailnet端末を確認できなかった")
    (baseline, baseline_exposure, state,
     baseline_source) = _load_tailnet_state(state_path)
    if state == "corrupt":
        return _tailnet_unknown(
            "tailnet端末のベースラインが壊れているため比べられない")
    if state == "missing":
        if not _write_tailnet_state(state_path, current, exposure,
                                    source):
            return _tailnet_unknown(
                "tailnet端末のベースラインを記録できなかった")
        return []
    if baseline_source != source:
        findings = _tailnet_unknown(
            "tailnet端末の読み取り形式が変わったため"
            "ベースラインと比べられない")
        if accept_changes and not _write_tailnet_state(
                state_path, current, exposure, source):
            findings += _tailnet_unknown(
                "tailnet端末の変化を受け入れとして記録できなかった")
        return findings
    findings = []
    new = current - baseline
    gone = baseline - current
    if new:
        findings.append(Finding(
            rule_id="R-ORINA-TAILNET-NEW",
            subject="tailnet:peers",
            summary=f"tailnetに新しい端末が{len(new)}件ある",
            proposal="自分の端末か管理画面で確かめる。覚えがなければ"
                     "承認後に端末を除名し鍵やセッションを見直す。"
                     "自分の端末なら --accept-tailnet-changes で"
                     "受け入れる",
            rollback="受け入れを取り消す場合は状態ファイルを"
                     "以前の内容へ戻す。除名した端末は再参加が必要",
            count=len(new)))
    if gone:
        findings.append(Finding(
            rule_id="R-ORINA-TAILNET-GONE",
            subject="tailnet:peers",
            summary=f"tailnetから消えた端末が{len(gone)}件ある",
            proposal="自分で除名したか、端末の紛失・故障でないか"
                     "確かめる。意図した消滅なら "
                     "--accept-tailnet-changes で受け入れる",
            rollback="受け入れを取り消す場合は状態ファイルを"
                     "以前の内容へ戻す",
            count=len(gone)))
    if exposure is not None:
        findings += _tailnet_exposure_finding(
            exposure, baseline_exposure)
    if findings and accept_changes:
        if not _write_tailnet_state(state_path, current, exposure,
                                    source):
            findings += _tailnet_unknown(
                "tailnet端末の変化を受け入れとして記録できなかった")
    return findings


def default_secret_targets(home: str = "") -> list:
    """既定の秘密情報ファイル候補 (分類, パス, 種別) を返す。

    存在しないものは点検側で黙って飛ばす。ここではパスを
    組み立てるだけで、ファイルは開かない。
    """
    home = home or os.path.expanduser("~")
    join = os.path.join
    targets = [
        ("ssh-dir", join(home, ".ssh"), "dir"),
        ("aws-dir", join(home, ".aws"), "dir"),
        ("aws-credentials", join(home, ".aws", "credentials"),
         "file"),
        ("gnupg-dir", join(home, ".gnupg"), "dir"),
        ("netrc", join(home, ".netrc"), "file"),
        ("docker-config", join(home, ".docker", "config.json"),
         "file"),
        ("kube-config", join(home, ".kube", "config"), "file"),
        ("env-file", join(home, ".env"), "file"),
        # 開発者が日常的に置くトークン入りファイル。開いた
        # 権限でも候補に無く素通りしていた
        ("gh-hosts", join(home, ".config", "gh", "hosts.yml"),
         "file"),
        ("npmrc", join(home, ".npmrc"), "file"),
        ("pypirc", join(home, ".pypirc"), "file"),
        ("git-credentials", join(home, ".git-credentials"),
         "file"),
        # DB・基盤系の平文資格情報も同じく素通りしていた
        ("pgpass", join(home, ".pgpass"), "file"),
        ("my-cnf", join(home, ".my.cnf"), "file"),
        ("vault-token", join(home, ".vault-token"), "file"),
        ("terraform-credentials",
         join(home, ".terraform.d", "credentials.tfrc.json"),
         "file"),
        ("cargo-credentials",
         join(home, ".cargo", "credentials.toml"), "file"),
        ("gem-credentials", join(home, ".gem", "credentials"),
         "file"),
        # クラウドCLIの資格情報も同じく素通りしていた
        ("gcloud-credentials",
         join(home, ".config", "gcloud",
              "application_default_credentials.json"), "file"),
        ("azure-tokens", join(home, ".azure", "accessTokens.json"),
         "file"),
        ("doctl-config",
         join(home, ".config", "doctl", "config.yaml"), "file"),
        ("fly-config", join(home, ".fly", "config.yml"), "file"),
        ("oci-config", join(home, ".oci", "config"), "file"),
        ("openstack-clouds",
         join(home, ".config", "openstack", "clouds.yaml"),
         "file"),
        # AIエージェントCLIのログイン資格情報も同じく素通り
        # していた (対象利用者が日常的に置く平文トークン)
        ("claude-credentials",
         join(home, ".claude", ".credentials.json"), "file"),
        ("codex-auth", join(home, ".codex", "auth.json"), "file"),
        ("gemini-oauth",
         join(home, ".gemini", "oauth_creds.json"), "file"),
        # 同期・ストレージ系CLIの平文資格情報も同じく
        # 素通りしていた (rcloneはクラウドのトークンを
        # 平文で持ち、boto/s3cfgはS3互換の鍵を持つ)
        ("rclone-config",
         join(home, ".config", "rclone", "rclone.conf"), "file"),
        ("boto-config", join(home, ".boto"), "file"),
        ("s3cfg", join(home, ".s3cfg"), "file"),
        ("containers-auth",
         join(home, ".config", "containers", "auth.json"),
         "file"),
        # 暗号鍵・デプロイ系CLIの平文資格情報も同じく
        # 素通りしていた (age秘密鍵は復号そのもの、
        # Pulumi/glab/Composerは平文トークンを持つ)
        ("age-keys",
         join(home, ".config", "age", "keys.txt"), "file"),
        ("sops-age-keys",
         join(home, ".config", "sops", "age", "keys.txt"),
         "file"),
        ("pulumi-credentials",
         join(home, ".pulumi", "credentials.json"), "file"),
        ("glab-config",
         join(home, ".config", "glab-cli", "config.yml"),
         "file"),
        ("composer-auth",
         join(home, ".composer", "auth.json"), "file"),
        # デプロイ基盤CLIのログイン資格情報も同じく素通り
        # していた (いずれも平文のOAuth/アクセストークン)
        ("wrangler-config",
         join(home, ".wrangler", "config", "default.toml"),
         "file"),
        ("vercel-auth",
         join(home, ".local", "share", "com.vercel.cli",
              "auth.json"), "file"),
        ("netlify-config",
         join(home, ".config", "netlify", "config.json"),
         "file"),
        ("supabase-token",
         join(home, ".supabase", "access-token"), "file"),
        ("railway-config",
         join(home, ".railway", "config.json"), "file"),
        # CI・ビルド系の設定も平文のトークン・パスワードを
        # 持ちうるのに素通りしていた (Sentry/CircleCIは
        # APIトークン、Maven/Gradle/pipは配布先の資格情報)
        ("sentryclirc", join(home, ".sentryclirc"), "file"),
        ("circleci-config",
         join(home, ".circleci", "cli.yml"), "file"),
        ("maven-settings",
         join(home, ".m2", "settings.xml"), "file"),
        ("gradle-properties",
         join(home, ".gradle", "gradle.properties"), "file"),
        ("pip-config",
         join(home, ".config", "pip", "pip.conf"), "file"),
        # 中堅クラウド・CDNのCLI設定も平文のAPIトークン・
        # 秘密鍵を持ちうるのに素通りしていた
        ("hcloud-config",
         join(home, ".config", "hcloud", "cli.toml"), "file"),
        ("linode-cli-config",
         join(home, ".config", "linode-cli"), "file"),
        ("vultr-cli-config", join(home, ".vultr-cli.yaml"),
         "file"),
        ("scw-config",
         join(home, ".config", "scw", "config.yaml"), "file"),
        ("edgerc", join(home, ".edgerc"), "file"),
        # データ基盤・決済系CLIの設定も平文のPAT・パスワード・
        # APIキーを直接持つのに素通りしていた (dbtの
        # profiles.ymlはDB接続先のパスワードそのもの)
        ("databrickscfg", join(home, ".databrickscfg"), "file"),
        ("snowflake-config",
         join(home, ".snowflake", "config.toml"), "file"),
        ("snowflake-connections",
         join(home, ".config", "snowflake", "connections.toml"),
         "file"),
        ("dbt-profiles",
         join(home, ".dbt", "profiles.yml"), "file"),
        ("stripe-config",
         join(home, ".config", "stripe", "config.toml"), "file"),
        ("terraformrc", join(home, ".terraformrc"), "file"),
        ("orina-dir", join(home, ".orina"), "dir"),
        ("orina-config", join(home, ".orina", "config.json"),
         "file"),
    ]
    standard_keys = ("id_rsa", "id_ed25519", "id_ecdsa", "id_dsa")
    for name in standard_keys:
        targets.append(
            ("ssh-private-key", join(home, ".ssh", name), "file"))
    # 標準名以外の秘密鍵 (id_work・deploy.pem 等) も日常的に
    # 置かれるが、固定候補だけでは開いた権限でも素通りした。
    # .ssh の名前だけを見て鍵らしいものを候補へ足す。中身は
    # 開かず、公開鍵 (.pub) と known_hosts・config は対象外
    try:
        ssh_names = sorted(os.listdir(join(home, ".ssh")))
    except OSError:
        ssh_names = []
    for name in ssh_names:
        if name in standard_keys or name.endswith(".pub"):
            continue
        if not (name.startswith("id_") or
                name.endswith((".pem", ".key"))):
            continue
        path = join(home, ".ssh", name)
        try:
            if stat.S_ISDIR(os.lstat(path).st_mode):
                continue
        except OSError:
            continue
        targets.append(("ssh-private-key", path, "file"))
    return targets


_SECRET_CATEGORY = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")

_SECRET_REASONS = {
    "group-other": "所有者以外にも権限が開いている",
    "special-bits": "setuid 等の特殊ビットが立っている",
    "owner": "所有者が巡回を実行するユーザーと違う",
    "parent-writable": "置き場所のディレクトリが所有者以外から"
                       "書き換えられる",
    "parent-owner": "置き場所のディレクトリの所有者が"
                    "巡回を実行するユーザーと違う",
    "default-acl": "既定ACLで中に作るファイルへ所有者以外の"
                   "権限が継承される",
    "parent-default-acl": "置き場所のディレクトリの既定ACLで"
                          "中に作るファイルへ所有者以外の権限が"
                          "継承される",
    "stat-failed": "権限を確認できなかった",
    "wrong-type": "想定したファイル・ディレクトリの形ではない",
}


def _default_acl_grants_others(raw: bytes) -> bool:
    """system.posix_acl_default が所有者以外へ権限を継承するか。

    既定ACLはディレクトリ自体のモードビットへ映らないため、
    700の .ssh でも中に作る新規ファイルへ他者の権限が付く。
    形式は版(u32 LE)+項目(tag u16, perm u16, id u32)の列で、
    名前付きユーザー/グループの実効権限は mask との積。
    読めない形は安全と扱わず True (要確認) にする。
    """
    if len(raw) < 4 or (len(raw) - 4) % 8:
        return True
    if int.from_bytes(raw[:4], "little") != 2:
        return True
    entries = []
    mask = 0o7
    for offset in range(4, len(raw), 8):
        tag = int.from_bytes(raw[offset:offset + 2], "little")
        perm = int.from_bytes(raw[offset + 2:offset + 4], "little")
        entries.append((tag, perm))
        if tag == 16:  # mask
            mask = perm
    # 1=user_obj は所有者自身。それ以外 (2=名前付きユーザー、
    # 4=所有グループ、8=名前付きグループ、32=その他) への
    # 実効権限が残れば継承で開く
    return any(tag in (2, 4, 8, 32) and perm & mask
               for tag, perm in entries)


def _default_acl_state(path, getxattr_fn):
    """既定ACLの状態: "grant" / "none" / "unknown"。"""
    try:
        raw = getxattr_fn(path, "system.posix_acl_default")
    except OSError as exc:
        # ENODATA (ACLなし) と ENOTSUP (非対応FS) は異常でない
        if exc.errno in (61, 95):
            return "none"
        return "unknown"
    return "grant" if _default_acl_grants_others(raw) else "none"


def check_secret_permissions(home: str = "", extra_paths=(),
                             lstat_fn=os.lstat, stat_fn=os.stat,
                             euid=None, getxattr_fn=None) -> list:
    """秘密情報ファイルの権限だけを点検する。中身は開かない。

    lstat / stat のメタデータ (権限・所有者・種別) だけを見て、
    グループ・他者への権限、特殊ビット、所有者の不一致を
    boundary とする。存在しない候補は異常ではないので飛ばし、
    確認できないもの (壊れたリンク・種別違い等) は安全と
    扱わず unknown にする。台帳へ残る summary / subject には
    パスを入れず分類と件数だけにし、パスは本人の画面に出る
    提案文にだけ含める。権限の変更は承認後のためしない。
    """
    if euid is None:
        euid = os.geteuid() if hasattr(os, "geteuid") else None
    if getxattr_fn is None:
        getxattr_fn = getattr(os, "getxattr", None)
    targets = list(default_secret_targets(home)) if home is not None \
        else []
    for item in extra_paths:
        if isinstance(item, (tuple, list)) and len(item) >= 2:
            category, path = item[0], item[1]
            kind = item[2] if len(item) > 2 else "any"
        else:
            category, path, kind = "specified", item, "any"
        if not isinstance(category, str) or \
                not _SECRET_CATEGORY.match(category):
            category = "specified"
        if kind not in ("file", "dir", "any"):
            kind = "any"
        targets.append((category, str(path), kind))

    grouped = {}  # (rule_id, category, reason) -> [paths]
    for category, path, kind in targets:
        try:
            info = lstat_fn(path)
        except FileNotFoundError:
            continue  # 無いものは異常ではない
        except OSError:
            grouped.setdefault(
                ("R-ORINA-SECRET-UNKNOWN", category,
                 "stat-failed"), []).append(path)
            continue
        was_link = stat.S_ISLNK(info.st_mode)
        if was_link:
            try:
                info = stat_fn(path)  # リンク先の権限を見る
            except OSError:
                grouped.setdefault(
                    ("R-ORINA-SECRET-UNKNOWN", category,
                     "stat-failed"), []).append(path)
                continue
        is_file = stat.S_ISREG(info.st_mode)
        is_dir = stat.S_ISDIR(info.st_mode)
        if (kind == "file" and not is_file) or \
                (kind == "dir" and not is_dir) or \
                (kind == "any" and not (is_file or is_dir)):
            grouped.setdefault(
                ("R-ORINA-SECRET-UNKNOWN", category,
                 "wrong-type"), []).append(path)
            continue
        if ledger.posix_permissions_meaningful() and info.st_mode & 0o077:
            grouped.setdefault(
                ("R-ORINA-SECRET-PERMS", category,
                 "group-other"), []).append(path)
        if ledger.posix_permissions_meaningful() and info.st_mode & 0o7000:
            grouped.setdefault(
                ("R-ORINA-SECRET-PERMS", category,
                 "special-bits"), []).append(path)
        # root で巡回する場合は所有者違いが通常運用でも起きる
        # ため、その場合だけ所有者判定をしない
        if euid not in (None, 0) and info.st_uid != euid:
            grouped.setdefault(
                ("R-ORINA-SECRET-PERMS", category,
                 "owner"), []).append(path)
        # ディレクトリ自体が700でも既定ACLがあれば、中に作る
        # 新規の秘密ファイルへ他者の権限が継承される。既存
        # ファイル側の所見では既定ACL自体は直らない
        if is_dir and getxattr_fn is not None and \
                ledger.posix_permissions_meaningful():
            state = _default_acl_state(path, getxattr_fn)
            if state == "grant":
                grouped.setdefault(
                    ("R-ORINA-SECRET-PERMS", category,
                     "default-acl"), []).append(path)
            elif state == "unknown":
                grouped.setdefault(
                    ("R-ORINA-SECRET-UNKNOWN", category,
                     "stat-failed"), []).append(path)

        # ファイル自体が600でも、置き場所が所有者以外から
        # 書き換えられれば差し替え・削除ができる。祖先を
        # ホーム (候補がホーム外ならルート) まで見る。
        # sticky ビット付きは他者のファイルを消せないので除く。
        if ledger.posix_permissions_meaningful():
            home_abs = os.path.abspath(
                home or os.path.expanduser("~")) if home else ""
            # リンク自体の置き場所に加え、実体の置き場所も
            # 見る。ファイル自体がリンクでなくても途中の
            # ディレクトリがリンクなら、実体側の祖先が
            # 書き換え可能なときに差し替えられるのに、
            # リンク側の祖先だけでは素通りしていた
            starts = [os.path.dirname(os.path.abspath(path))]
            target_dir = os.path.dirname(os.path.realpath(path))
            if target_dir not in starts:
                starts.append(target_dir)
            for start in starts:
                ancestor = start
                while True:
                    try:
                        ainfo = stat_fn(ancestor)
                    except OSError:
                        grouped.setdefault(
                            ("R-ORINA-SECRET-UNKNOWN", "ancestor-dir",
                             "stat-failed"), [])
                        if ancestor not in grouped[
                                ("R-ORINA-SECRET-UNKNOWN",
                                 "ancestor-dir", "stat-failed")]:
                            grouped[("R-ORINA-SECRET-UNKNOWN",
                                     "ancestor-dir",
                                     "stat-failed")].append(ancestor)
                        break
                    if stat.S_ISDIR(ainfo.st_mode):
                        if ainfo.st_mode & 0o022 and \
                                not ainfo.st_mode & 0o1000:
                            paths = grouped.setdefault(
                                ("R-ORINA-SECRET-PERMS", "ancestor-dir",
                                 "parent-writable"), [])
                            if ancestor not in paths:
                                paths.append(ancestor)
                        if euid not in (None, 0) and \
                                ainfo.st_uid not in (euid, 0):
                            paths = grouped.setdefault(
                                ("R-ORINA-SECRET-PERMS", "ancestor-dir",
                                 "parent-owner"), [])
                            if ancestor not in paths:
                                paths.append(ancestor)
                        # 祖先の既定ACLも、そこへ直接作る秘密
                        # ファイルへ他者の権限を継承させる
                        if getxattr_fn is not None:
                            state = _default_acl_state(
                                ancestor, getxattr_fn)
                            if state == "grant":
                                paths = grouped.setdefault(
                                    ("R-ORINA-SECRET-PERMS",
                                     "ancestor-dir",
                                     "parent-default-acl"), [])
                                if ancestor not in paths:
                                    paths.append(ancestor)
                            elif state == "unknown":
                                paths = grouped.setdefault(
                                    ("R-ORINA-SECRET-UNKNOWN",
                                     "ancestor-dir",
                                     "stat-failed"), [])
                                if ancestor not in paths:
                                    paths.append(ancestor)
                    if ancestor in (home_abs,
                                    os.path.realpath(home_abs)
                                    if home_abs else "") or \
                            os.path.dirname(ancestor) == ancestor:
                        break
                    ancestor = os.path.dirname(ancestor)

    # 秘密ディレクトリ自体として既定ACLを出した場所は、
    # 中のファイルの祖先としても重ねて出さない
    flagged = {path for (rule_id, category, reason), paths
               in grouped.items() if reason == "default-acl"
               for path in paths}
    ancestor_key = ("R-ORINA-SECRET-PERMS", "ancestor-dir",
                    "parent-default-acl")
    if ancestor_key in grouped:
        grouped[ancestor_key] = [p for p in grouped[ancestor_key]
                                 if p not in flagged]
        if not grouped[ancestor_key]:
            del grouped[ancestor_key]

    findings = []
    for (rule_id, category, reason), paths in sorted(grouped.items()):
        shown = ", ".join(paths)
        if rule_id == "R-ORINA-SECRET-PERMS" and \
                reason in ("parent-writable", "parent-owner"):
            proposal = (
                "承認後に所有者以外への書き込みを外し所有者を"
                f"確かめる (chmod go-w): {shown}。"
                "絞る前に共有が必要な相手がいないか確かめる")
            rollback = "元の権限へ戻す (戻すと漏えい面も戻る)"
        elif rule_id == "R-ORINA-SECRET-PERMS" and \
                reason in ("default-acl", "parent-default-acl"):
            proposal = (
                "承認後に既定ACLを外す (外す前に getfacl で記録し、"
                f"setfacl -k): {shown}。"
                "外す前に共有が必要な相手がいないか確かめる")
            rollback = "記録した既定ACLへ戻す (戻すと継承も戻る)"
        elif rule_id == "R-ORINA-SECRET-PERMS":
            proposal = (
                "承認後に所有者だけの権限へ絞る"
                f" (ファイルは chmod 600、ディレクトリは chmod 700): "
                f"{shown}。絞る前に共有が必要な相手がいないか確かめる")
            rollback = "元の権限へ戻す (戻すと漏えい面も戻る)"
        else:
            proposal = f"手元で実体と権限を確かめる: {shown}"
            rollback = "確認だけなので戻しは不要"
        findings.append(Finding(
            rule_id=rule_id,
            subject=f"secret:{category}",
            summary=f"秘密情報ファイル ({category}) が{len(paths)}件、"
                    + _SECRET_REASONS[reason],
            proposal=proposal,
            rollback=rollback,
            count=len(paths)))
    return findings


def check_ledger(path: str) -> list:
    payload = ledger.verify(path)
    if payload["ok"]:
        return []
    return [Finding(
        rule_id="R-ORINA-LEDGER-BROKEN",
        subject="ledger",
        summary=f"台帳チェーンが{payload['broken_at']}行目で"
                f"切れている ({payload['reason']})",
        proposal="台帳への追記を止め、バックアップと突き合わせて"
                 "改変か破損かを切り分ける",
        rollback="切り分けが終わるまで復元しない")]


def _write_bytes_no_block(path: str, blob: bytes) -> None:
    """合成ファイルへバイト列を書く。書き先が FIFO・デバイスへ
    差し替わっていると素の open は読み手待ちで止まり測定が
    戻らない (合成で実測: 3秒で戻らない)。止まらない開き方で
    開き、通常ファイルでなければ書かずに止める。"""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC
                 | getattr(os, "O_NONBLOCK", 0)
                 | getattr(os, "O_CLOEXEC", 0), 0o600)
    try:
        is_regular = stat.S_ISREG(os.fstat(fd).st_mode)
    except BaseException:
        os.close(fd)
        raise
    if not is_regular:
        os.close(fd)
        raise ValueError("合成ファイルの書き先が通常ファイルでない")
    with os.fdopen(fd, "wb") as handle:
        handle.write(blob)


def _read_bytes_no_block(path: str) -> bytes:
    """合成ファイルを読む。読み先が FIFO・デバイスへ差し替わって
    いると素の open は書き手待ちで止まり測定が戻らない (合成で
    実測: 3秒で戻らない)。止まらない開き方で開き、通常ファイル
    でなければ読まずに止める。"""
    fd = os.open(path, os.O_RDONLY
                 | getattr(os, "O_NONBLOCK", 0)
                 | getattr(os, "O_CLOEXEC", 0))
    try:
        is_regular = stat.S_ISREG(os.fstat(fd).st_mode)
    except BaseException:
        os.close(fd)
        raise
    if not is_regular:
        os.close(fd)
        raise ValueError("合成ファイルの読み先が通常ファイルでない")
    with os.fdopen(fd, "rb") as handle:
        return handle.read()


def _write_synthetic_ledger(path: str, rows: int) -> None:
    """巡回所見と同形の合成台帳を書く (実台帳には触れない)。

    append は追記のたびに全行を走査するため、大きな合成台帳を
    append で作ると構築自体が二乗時間になる。ここでは append が
    書く欄の並び・hash・prev_hash の連なりをそのまま組み立て、
    測定前に ledger.verify を通ることを呼び出し側で確かめる。
    ts は未来にならないよう現在から行数分だけ遡って1分間隔で置く。
    """
    verdict, quote = RULES["R-ORINA-SSH-PASSWORD"]
    canonical = hashlib.sha256(
        b"R-ORINA-SSH-PASSWORD|sshd").hexdigest()
    base = datetime.datetime.now(ledger.JST).replace(
        microsecond=0) - datetime.timedelta(seconds=60 * rows + 3600)
    prev_hash = "genesis:empty"
    # 書き先が FIFO・デバイスへ差し替わっていると素の open は
    # 読み手待ちで止まり測定が戻らない (合成で実測: 3秒で
    # 戻らない)。止まらない開き方で開き、通常ファイルで
    # なければ書かずに止める
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC
                 | getattr(os, "O_NONBLOCK", 0)
                 | getattr(os, "O_CLOEXEC", 0), 0o600)
    try:
        is_regular = stat.S_ISREG(os.fstat(fd).st_mode)
    except BaseException:
        os.close(fd)
        raise
    if not is_regular:
        os.close(fd)
        raise ValueError("合成台帳の書き先が通常ファイルでない")
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        for index in range(rows):
            record = {
                "schema": ledger.SCHEMA_VERSION,
                "task_id": f"{index:032x}",
                "ts": (base + datetime.timedelta(
                    seconds=60 * index)).isoformat(timespec="seconds"),
                "tier": "light",
                "source": SOURCE,
                "actor": ACTOR,
                "action": ACTION,
                "target": canonical[:16],
                "input_hash": canonical,
                "decision": verdict,
                "rule_id": "R-ORINA-SSH-PASSWORD",
                "rule_quote": quote,
                "decision_reason": "SSHのパスワード認証が有効になっている",
                "executor": "",
                "ai_called": False,
                "result": "observed",
                "duration_ms": None,
                "policy_version": policy.POLICY_VERSION,
                "effect_digest": "",
                "scope": "",
                "prev_hash": prev_hash,
                "detail": {"count": 1, "subject": "sshd"},
            }
            record["hash"] = ledger._record_hash(record)
            prev_hash = record["hash"]
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")


def measure_ledger_verify_scaling(
        sizes=(0, 45, 100, 500, 1000, 5000, 10000), repeats=10,
        clock=time.perf_counter) -> dict:
    """台帳検証ステップの所要時間が台帳行数でどう伸びるか測る。

    合成台帳 (巡回所見と同形) を一時ディレクトリへ作り、
    check_ledger を repeats 回測って中央値・最小・最大と
    1行あたりの中央値を返す。あわせて行数>0 の中央値へ
    直線を当てはめた傾き (ms/行) と切片を返す。実台帳は
    読まない。合成台帳が検証を通らなければ測定せず止める
    (壊れた台帳は途中で走査が止まり、伸びを測れないため)。
    """
    sizes = tuple(sizes)
    if (not sizes or any(type(n) is not int or n < 0 for n in sizes)
            or type(repeats) is not int or repeats < 1):
        raise ValueError("測定条件が不正")
    rows = []
    with tempfile.TemporaryDirectory() as tmp:
        for size in sizes:
            path = os.path.join(tmp, f"synthetic-{size}.jsonl")
            _write_synthetic_ledger(path, size)
            payload = ledger.verify(path)
            if not payload["ok"] or payload["rows"] != size:
                raise ValueError("合成台帳が検証を通らない")
            durations = []
            for _ in range(repeats):
                started = clock()
                findings = check_ledger(path)
                durations.append(
                    max(0.0, clock() - started) * 1000)
                if findings:
                    raise ValueError("合成台帳が検証を通らない")
            median_ms = statistics.median(durations)
            rows.append({
                "rows": size,
                "bytes": os.path.getsize(path),
                "repeats": repeats,
                "median_ms": round(median_ms, 3),
                "min_ms": round(min(durations), 3),
                "max_ms": round(max(durations), 3),
                "median_us_per_row": (
                    round(median_ms * 1000 / size, 1) if size else None),
            })
    points = [(r["rows"], r["median_ms"]) for r in rows if r["rows"]]
    slope = intercept = None
    if len(points) >= 2:
        mean_x = statistics.fmean(x for x, _ in points)
        mean_y = statistics.fmean(y for _, y in points)
        denom = sum((x - mean_x) ** 2 for x, _ in points)
        if denom:
            slope = sum((x - mean_x) * (y - mean_y)
                        for x, y in points) / denom
            intercept = mean_y - slope * mean_x
    return {
        "synthetic": True,
        "rows": rows,
        "slope_ms_per_row": (
            round(slope, 6) if slope is not None else None),
        "intercept_ms": (
            round(intercept, 3) if intercept is not None else None),
    }


def measure_ledger_append_scaling(
        sizes=(0, 45, 100, 500, 1000, 5000, 10000), repeats=10,
        findings=1, clock=time.perf_counter) -> dict:
    """台帳への所見記録 (追記側) の所要時間が行数でどう伸びるか測る。

    合成台帳 (巡回所見と同形) を一時ディレクトリへ作り、
    repeats 回とも同じ行数から始めて findings 件の所見を
    巡回記録と同じ形で ledger.append し、合計の中央値・
    最小・最大と1件あたりの中央値を返す。append は追記の
    たびに全行を走査して prev_hash を確かめ、fsync まで
    するため、検証側 (check_ledger) と違い固定費も含む。
    あわせて行数>0 の1件あたり中央値へ直線を当てはめた
    傾き (ms/行) と切片を返す。実台帳は読まない。合成台帳
    が検証を通らなければ測定せず止める。最後の追記後も
    検証を通ることを確かめる。
    """
    sizes = tuple(sizes)
    if (not sizes or any(type(n) is not int or n < 0 for n in sizes)
            or type(repeats) is not int or repeats < 1
            or type(findings) is not int or findings < 1):
        raise ValueError("測定条件が不正")
    verdict, quote = RULES["R-ORINA-SSH-PASSWORD"]
    decision = policy.Decision(
        verdict, "R-ORINA-SSH-PASSWORD", quote,
        "SSHのパスワード認証が有効になっている")
    canonical = hashlib.sha256(
        b"R-ORINA-SSH-PASSWORD|sshd").hexdigest()
    rows = []
    with tempfile.TemporaryDirectory() as tmp:
        for size in sizes:
            base = os.path.join(tmp, f"synthetic-{size}.jsonl")
            work = os.path.join(tmp, f"work-{size}.jsonl")
            _write_synthetic_ledger(base, size)
            payload = ledger.verify(base)
            if not payload["ok"] or payload["rows"] != size:
                raise ValueError("合成台帳が検証を通らない")
            durations = []
            for _ in range(repeats):
                # 毎回同じ行数から始める。コピーは計測の外
                shutil.copyfile(base, work)
                started = clock()
                for _ in range(findings):
                    ledger.append(
                        work, tier="light", source=SOURCE,
                        actor=ACTOR, action=ACTION,
                        decision=decision, input_text=canonical,
                        target=canonical[:16], result="observed",
                        policy_version=policy.POLICY_VERSION,
                        detail={"count": 1, "subject": "sshd"})
                durations.append(
                    max(0.0, clock() - started) * 1000)
            payload = ledger.verify(work)
            if not payload["ok"] or payload["rows"] != size + findings:
                raise ValueError("追記後の合成台帳が検証を通らない")
            median_ms = statistics.median(durations)
            per_finding_ms = median_ms / findings
            rows.append({
                "rows": size,
                "bytes": os.path.getsize(base),
                "repeats": repeats,
                "findings": findings,
                "median_ms": round(median_ms, 3),
                "min_ms": round(min(durations), 3),
                "max_ms": round(max(durations), 3),
                "median_ms_per_finding": round(per_finding_ms, 3),
                "median_us_per_row": (
                    round(per_finding_ms * 1000 / size, 1)
                    if size else None),
            })
    points = [(r["rows"], r["median_ms_per_finding"])
              for r in rows if r["rows"]]
    slope = intercept = None
    if len(points) >= 2:
        mean_x = statistics.fmean(x for x, _ in points)
        mean_y = statistics.fmean(y for _, y in points)
        denom = sum((x - mean_x) ** 2 for x, _ in points)
        if denom:
            slope = sum((x - mean_x) * (y - mean_y)
                        for x, y in points) / denom
            intercept = mean_y - slope * mean_x
    return {
        "synthetic": True,
        "rows": rows,
        "slope_ms_per_row": (
            round(slope, 6) if slope is not None else None),
        "intercept_ms": (
            round(intercept, 3) if intercept is not None else None),
    }


def check_baseline(path: str) -> list:
    baseline = guardian.load_baseline(path)
    if baseline["known_sources"] or baseline["known_fingerprints"]:
        return []
    return [Finding(
        rule_id="R-ORINA-NO-BASELINE",
        subject="baseline",
        summary="既知接続元が未登録",
        proposal="自分の端末のtailnet IPか鍵指紋を "
                 "guardian-baseline.json へ登録する",
        rollback="登録を消せば元に戻る")]


def authorized_keys_paths_from_sshd(home: str, config_path=None,
                                    username: str = "",
                                    read=None,
                                    glob_fn=glob.glob):
    configured, _command, _ca = _authorized_keys_sshd_state(
        home, config_path=config_path, username=username,
        read=read, glob_fn=glob_fn)
    return configured


def _authorized_keys_sshd_state(home: str, config_path=None,
                                username: str = "",
                                read=None,
                                glob_fn=glob.glob):
    """sshd_config の AuthorizedKeysFile が指す置き場を返す。

    戻り値は、設定が無い・指定が無い場合 None (既定の置き場を
    使う)、読めない場合 _SSHD_CONFIG_UNREADABLE、指定がある
    場合は展開済みパスのリスト (none のみなら空リスト)。
    全体・Match all の実効値と条件付き Match の値をすべて
    集める (条件に合う接続ではそちらの置き場が使われるため)。
    %h は home、%u はユーザー名、%% は % へ展開し、相対パスは
    home 基準にする。パス自体は所見や台帳へ残さない。
    """
    if config_path is None:
        config_path = "C:\\ProgramData\\ssh\\sshd_config" \
            if os.name == "nt" else "/etc/ssh/sshd_config"
    read = read or _read_sshd_config_text
    settings = _sshd_auth_settings_in_file(
        config_path, read, glob_fn, frozenset(), 0, {})
    if settings is _SSHD_CONFIG_MISSING:
        return None, False, False
    if settings is _SSHD_CONFIG_UNREADABLE:
        return settings, False, False
    # AuthorizedKeysCommand が有効だと、ファイルに無い鍵でも
    # コマンドの出力でログインできる。ファイルだけ見て沈黙
    # すると、コマンド側へ足された鍵を見逃すため有無も返す
    # (コマンド名自体は所見や台帳へ残さない)
    command = settings.get(
        "all_authorizedkeyscommand",
        settings.get("authorizedkeyscommand"))
    command_active = bool(command) and command != "none"
    if not command_active:
        command_active = any(
            block.get("authorizedkeyscommand")
            and block["authorizedkeyscommand"] != "none"
            for block in settings.get("match_blocks") or [])
    # TrustedUserCAKeys が設定されると、その CA が署名した
    # 証明書は authorized_keys に無くてもログインできる。
    # ファイルだけ見て沈黙すると、CA 側で発行された証明書を
    # 見逃すため有無も返す (置き場自体は残さない)。全体・
    # Match all・条件付き Match のどれにあっても、その接続
    # では効くため設定があれば有効として扱う
    ca_active = bool(
        settings.get("all_trustedusercakeys")
        or settings.get("trustedusercakeys")
        or any(block.get("trustedusercakeys")
               for block in settings.get("match_blocks") or []))
    values = []
    effective = settings.get("all_authorizedkeysfile",
                             settings.get("authorizedkeysfile"))
    if effective:
        values.append(effective)
    for block in settings.get("match_blocks") or []:
        if block.get("authorizedkeysfile"):
            values.append(block["authorizedkeysfile"])
    if not values:
        return None, command_active, ca_active
    paths = []
    for value in values:
        for token in value.split():
            if token.lower() == "none":
                continue
            if "%u" in token and not username:
                try:
                    username = getpass.getuser()
                except Exception:
                    return (_SSHD_CONFIG_UNREADABLE, command_active,
                            ca_active)
            expanded = token.replace("%%", "\0") \
                .replace("%h", home).replace("%u", username) \
                .replace("\0", "%")
            if not os.path.isabs(expanded):
                expanded = os.path.join(home, expanded)
            if expanded not in paths:
                paths.append(expanded)
    return paths, command_active, ca_active


def check_authorized_keys(baseline_path: str, paths=None,
                          home: str = "",
                          sshd_config_path=None,
                          username: str = "") -> list:
    """authorized_keys の現在の鍵が登録済み指紋だけかを見る。

    init は authorized_keys の指紋を baseline へ登録するが、
    以後に鍵を足されてもログインに使われるまで誰も気づけない
    (永続化の入口)。巡回で読み直し、未登録の鍵があれば件数
    だけを boundary にする。指紋・鍵本文・パスは所見へ残さない。
    登録済み指紋が無い baseline では判定材料が無いため沈黙し
    (未登録自体は NO-BASELINE 側)、既定の置き場にファイルが
    無い場合も沈黙する (置き場が別・証明書のみの構成を毎回
    boundary にしない)。明示指定された置き場が無い・読めない・
    形の崩れた行がある場合は、未登録の鍵が無いとは言えない
    ため UNKNOWN にする。鍵が減る分は失効方向なので沈黙する。
    baseline に鍵+オプションの組があれば組で比べる (既知鍵を
    制限なし・cert-authority 等で足し直す形も未登録の組として
    数える)。組が無い旧 baseline では指紋だけで比べる。
    置き場の明示指定が無ければ sshd_config の
    AuthorizedKeysFile を読み、sshd が実際に使う置き場を見る
    (既定の置き場だけ見ると、置き場を変えた機体では未登録の
    鍵を足されても沈黙する)。設定が読めなければ UNKNOWN、
    none のみ・指定先にファイルが無ければ鍵認証の入口が無い
    ため沈黙する。ただし AuthorizedKeysCommand が有効だと
    ファイルに無い鍵でもコマンドの出力でログインできるため、
    ファイルがきれいでも・none でも UNKNOWN にする (コマンド
    の出力自体は巡回では実行しない)。TrustedUserCAKeys が
    設定されている場合も、その CA 署名の証明書はファイルに
    無くても通るため同じく UNKNOWN にする。
    """
    baseline = guardian.load_baseline(baseline_path)
    known = set(baseline["known_fingerprints"])
    # 空リストは「登録済みで0件」。キーの有無で判定し、
    # 空を旧 baseline (キー無し) と混ぜない。混ぜると鍵
    # ファイルが無かった機体へ後から鍵を足されても沈黙する
    entries_mode = "known_authorized_key_entries" in baseline
    known_entries = set(
        baseline.get("known_authorized_key_entries") or [])
    if not known and not entries_mode:
        return []
    explicit = paths is not None
    unknown = Finding(
        rule_id="R-ORINA-AUTHORIZED-KEY-UNKNOWN",
        subject="authorized-keys",
        summary="authorized_keys を確認できず、未登録の鍵が"
                "無いとは言えない",
        proposal="authorized_keys の置き場と形を確認する。"
                 "読めない理由が分からない間は鍵が増えて"
                 "いないとは扱わない",
        rollback="確認だけなので戻しは不要")
    if explicit and any(not os.path.lexists(p) for p in paths):
        return [unknown]
    command_findings = []
    if not explicit:
        base = home or os.path.expanduser("~")
        configured, command_active, ca_active = \
            _authorized_keys_sshd_state(
                base, config_path=sshd_config_path,
                username=username)
        if configured is _SSHD_CONFIG_UNREADABLE:
            return [unknown]
        if command_active:
            command_findings = [Finding(
                rule_id="R-ORINA-AUTHORIZED-KEY-UNKNOWN",
                subject="authorized-keys",
                summary="AuthorizedKeysCommand 経由で渡される鍵を"
                        "確認できず、未登録の鍵が無いとは言えない",
                proposal="コマンドが出力する鍵が登録済みだけか"
                         "確認する。意図しない設定なら、承認後に"
                         "無効化する",
                rollback="確認だけなので戻しは不要")]
        if ca_active:
            command_findings.append(Finding(
                rule_id="R-ORINA-AUTHORIZED-KEY-UNKNOWN",
                subject="authorized-keys",
                summary="TrustedUserCAKeys の CA が署名した"
                        "証明書を確認できず、未登録の鍵が"
                        "無いとは言えない",
                proposal="信頼する CA と発行先が意図どおりか"
                         "確認する。意図しない設定なら、承認後に"
                         "取り除く",
                rollback="確認だけなので戻しは不要"))
        if configured is None:
            paths = [os.path.join(base, ".ssh", name) for name in
                     ("authorized_keys", "authorized_keys2")]
        else:
            paths = configured
        paths = [p for p in paths if os.path.lexists(p)]
        if not paths:
            return command_findings
    try:
        if entries_mode:
            current, skipped = guardian.authorized_key_entry_hashes(
                list(paths))
            new = [entry for entry in current
                   if entry not in known_entries]
        else:
            current, skipped = guardian.authorized_key_fingerprints(
                list(paths))
            new = [fp for fp in current if fp not in known]
    except (OSError, ValueError):
        return [unknown]
    findings = []
    if new:
        findings.append(Finding(
            rule_id="R-ORINA-AUTHORIZED-KEY-NEW",
            subject="authorized-keys",
            summary=f"登録されていない鍵が authorized_keys に"
                    f"{len(new)}件ある",
            proposal="自分で足した鍵なら orina init で登録し直す。"
                     "覚えがなければ、消す前に該当行を控えて"
                     "承認後に取り除く",
            rollback="取り除いた行を戻せば元に戻る",
            count=len(new)))
    if skipped:
        findings.append(Finding(
            rule_id="R-ORINA-AUTHORIZED-KEY-UNKNOWN",
            subject="authorized-keys",
            summary=f"authorized_keys に形の崩れた行が{skipped}件"
                    "あり、その鍵を確認できない",
            proposal="崩れた行が何かを確認する。意図した鍵なら"
                     "正しい形へ直して orina init で登録し直す",
            rollback="確認だけなので戻しは不要",
            count=skipped))
    return findings + command_findings


def check_user_units(baseline_path: str, dirs=None,
                     home: str = "") -> list:
    """systemd user ユニットが登録済みの組だけかを見る。

    init は ~/.config/systemd/user 等のユニット・有効化リンク・
    drop-in のハッシュを baseline へ登録する (0件でも登録済み
    として残す)。以後に .service / .timer を足されたり既存の
    ExecStart を書き換えられたり .wants へリンクを足されたり
    すると、ログインや待ち受けに現れる前に永続化が成立する
    ため、巡回で読み直し未登録の組の件数だけを boundary に
    する。名前・中身・パスは所見へ残さない。登録が無い旧
    baseline では判定材料が無いため沈黙し、ユニットが減る分は
    無効化方向なので沈黙する。読めない・形が崩れている場合は
    未登録が無いとは言えないため UNKNOWN にする。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_user_units" not in baseline:
        return []
    known = set(baseline["known_user_units"])
    try:
        current = guardian.user_unit_hashes(
            list(dirs) if dirs is not None else None, home=home)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-USER-UNIT-UNKNOWN",
            subject="user-units",
            summary="systemd user ユニットを確認できず、未登録の"
                    "ユニットが無いとは言えない",
            proposal="~/.config/systemd/user の置き場と中身の形を"
                     "確認する。読めない理由が分からない間は"
                     "増えていないとは扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [unit for unit in current if unit not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-USER-UNIT-NEW",
        subject="user-units",
        summary=f"登録されていない systemd user ユニットが"
                f"{len(new)}件ある (追加・書き換え・有効化)",
        proposal="自分で置いた・直したユニットなら orina init で"
                 "登録し直す。覚えがなければ、消す前に該当"
                 "ユニットを控えて承認後に無効化・取り除く",
        rollback="控えたユニットと有効化リンクを戻せば元に戻る",
        count=len(new))]



def check_crontab(baseline_path: str, runner=None) -> list:
    """crontab が登録済みの行だけかを見る。

    init は crontab の有効行のハッシュを baseline へ登録する
    (0件でも登録済みとして残す)。以後に行を足されたり既存行
    のコマンドを書き換えられたりすると、実行時刻が来る前に
    永続化が成立するため、巡回で読み直し未登録の行の件数
    だけを boundary にする。行の中身は所見へ残さない。登録が
    無い旧 baseline では判定材料が無いため沈黙し、行が減る分
    は無効化方向なので沈黙する。読めない場合は未登録が無い
    とは言えないため UNKNOWN にする。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_crontab" not in baseline:
        return []
    known = set(baseline["known_crontab"])
    try:
        current = guardian.crontab_hashes(runner=runner)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-CRONTAB-UNKNOWN",
            subject="crontab",
            summary="crontab を確認できず、未登録の行が無いとは"
                    "言えない",
            proposal="crontab -l が読めるか確認する。読めない"
                     "理由が分からない間は増えていないとは"
                     "扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [line for line in current if line not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-CRONTAB-NEW",
        subject="crontab",
        summary=f"登録されていない crontab の行が{len(new)}件"
                "ある (追加・書き換え)",
        proposal="自分で足した・直した行なら orina init で"
                 "登録し直す。覚えがなければ、消す前に該当行を"
                 "控えて承認後に取り除く",
        rollback="控えた行を戻せば元に戻る",
        count=len(new))]


def check_shell_rc(baseline_path: str, home: str = "") -> list:
    """シェル起動ファイルが登録済みの行だけかを見る。

    init は ~/.bashrc 等の有効行のハッシュを baseline へ
    登録する (0件でも登録済みとして残す)。以後に行を
    足されたり既存行を書き換えられたりすると、次にシェルを
    開くまで永続化が見えないため、巡回で読み直し未登録の
    行の件数だけを boundary にする。行の中身は所見へ
    残さない。登録が無い旧 baseline では判定材料が無い
    ため沈黙し、行が減る分は無効化方向なので沈黙する。
    読めない場合は未登録が無いとは言えないため UNKNOWN
    にする。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_shell_rc" not in baseline:
        return []
    known = set(baseline["known_shell_rc"])
    try:
        current = guardian.shell_rc_hashes(home=home)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-SHELL-RC-UNKNOWN",
            subject="shell-rc",
            summary="シェル起動ファイルを確認できず、未登録の"
                    "行が無いとは言えない",
            proposal="~/.bashrc 等の置き場と形を確認する。"
                     "読めない理由が分からない間は増えて"
                     "いないとは扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [line for line in current if line not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-SHELL-RC-NEW",
        subject="shell-rc",
        summary=f"登録されていないシェル起動ファイルの行が"
                f"{len(new)}件ある (追加・書き換え)",
        proposal="自分で足した・直した行なら orina init で"
                 "登録し直す。覚えがなければ、消す前に該当行を"
                 "控えて承認後に取り除く",
        rollback="控えた行を戻せば元に戻る",
        count=len(new))]


def check_autostart(baseline_path: str, home: str = "",
                    dir_path: str = "") -> list:
    """XDG autostart が登録済みの項目だけかを見る。

    init は ~/.config/autostart の .desktop のハッシュを
    baseline へ登録する (0件でも登録済みとして残す)。以後
    に項目を足されたり既存の Exec を書き換えられたりすると、
    次にデスクトップへログインするまで永続化が見えない
    ため、巡回で読み直し未登録の組の件数だけを boundary
    にする。名前と中身は所見へ残さない。登録が無い旧
    baseline では判定材料が無いため沈黙し、項目が減る分
    は無効化方向なので沈黙する。読めない場合は未登録が
    無いとは言えないため UNKNOWN にする。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_autostart" not in baseline:
        return []
    known = set(baseline["known_autostart"])
    try:
        current = guardian.autostart_hashes(
            dir_path=dir_path, home=home)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-AUTOSTART-UNKNOWN",
            subject="autostart",
            summary="XDG autostart を確認できず、未登録の"
                    "項目が無いとは言えない",
            proposal="~/.config/autostart の置き場と形を確認"
                     "する。読めない理由が分からない間は"
                     "増えていないとは扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-AUTOSTART-NEW",
        subject="autostart",
        summary=f"登録されていない XDG autostart の項目が"
                f"{len(new)}件ある (追加・書き換え)",
        proposal="自分で置いた・直した項目なら orina init で"
                 "登録し直す。覚えがなければ、消す前に該当"
                 "項目を控えて承認後に取り除く",
        rollback="控えた項目を戻せば元に戻る",
        count=len(new))]


def check_git_config(baseline_path: str, home: str = "") -> list:
    """git 設定の実行系キーが登録済みの組だけかを見る。

    init は ~/.gitconfig と ~/.config/git/config の
    credential.helper・core.pager・include.path 等の
    ハッシュを baseline へ登録する (0件でも登録済み
    として残す)。以後に足されたり書き換えられたり
    すると、次に git を使うまで永続化が見えないため、
    巡回で読み直し未登録の組の件数だけを boundary に
    する。中身は所見へ残さない。通常の設定変更では
    鳴らさない。登録が無い旧 baseline では沈黙し、
    減る分も沈黙する。読めない場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_git_config" not in baseline:
        return []
    known = set(baseline["known_git_config"])
    try:
        current = guardian.git_config_hashes(home=home)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-GIT-CONFIG-UNKNOWN",
            subject="git-config",
            summary="git 設定を確認できず、未登録の実行系"
                    "キーが無いとは言えない",
            proposal="~/.gitconfig と ~/.config/git/config の"
                     "置き場と形を確認する。読めない理由が"
                     "分からない間は増えていないとは扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-GIT-CONFIG-NEW",
        subject="git-config",
        summary=f"登録されていない git 設定の実行系キーが"
                f"{len(new)}件ある (追加・書き換え)",
        proposal="自分で足した・直したキーなら orina init で"
                 "登録し直す。覚えがなければ、消す前に該当"
                 "キーを控えて承認後に取り除く",
        rollback="控えたキーを戻せば元に戻る",
        count=len(new))]


def check_environment_d(baseline_path: str, home: str = "") -> list:
    """environment.d の危険な変数が登録済みの組だけかを見る。

    init は ~/.config/environment.d/*.conf と
    ~/.pam_environment の LD_PRELOAD・PATH 等のハッシュを
    baseline へ登録する (0件でも登録済みとして残す)。
    以後に足されたり書き換えられたりすると、次の
    ログインまで永続化・注入が見えないため、巡回で
    読み直し未登録の組の件数だけを boundary にする。
    中身は所見へ残さない。通常の変数変更では鳴らさない。
    登録が無い旧 baseline では沈黙し、減る分も沈黙する。
    読めない場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_environment_d" not in baseline:
        return []
    known = set(baseline["known_environment_d"])
    try:
        current = guardian.environment_d_hashes(home=home)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-ENVIRONMENT-D-UNKNOWN",
            subject="environment-d",
            summary="environment.d を確認できず、未登録の"
                    "危険な環境変数が無いとは言えない",
            proposal="~/.config/environment.d と "
                     "~/.pam_environment の置き場と形を確認"
                     "する。読めない理由が分からない間は"
                     "増えていないとは扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-ENVIRONMENT-D-NEW",
        subject="environment-d",
        summary=f"登録されていない environment.d の危険な"
                f"環境変数が{len(new)}件ある (追加・書き換え)",
        proposal="自分で足した・直した変数なら orina init で"
                 "登録し直す。覚えがなければ、消す前に該当"
                 "変数を控えて承認後に取り除く",
        rollback="控えた変数を戻せば元に戻る",
        count=len(new))]


def check_ssh_config(baseline_path: str, home: str = "") -> list:
    """SSH 設定の実行系指令が登録済みの組だけかを見る。

    init は ~/.ssh/config の ProxyCommand・LocalCommand・
    Match exec・Include 等と ~/.ssh/rc のハッシュを
    baseline へ登録する (0件でも登録済みとして残す)。
    以後に足されたり書き換えられたりすると、次に ssh を
    使うまで永続化が見えないため、巡回で読み直し未登録の
    組の件数だけを boundary にする。中身は所見へ残さない。
    通常の設定変更では鳴らさない。登録が無い旧 baseline
    では沈黙し、減る分も沈黙する。読めない場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_ssh_config" not in baseline:
        return []
    known = set(baseline["known_ssh_config"])
    try:
        current = guardian.ssh_config_hashes(home=home)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-SSH-CONFIG-UNKNOWN",
            subject="ssh-config",
            summary="SSH クライアント設定を確認できず、"
                    "未登録の実行系指令が無いとは言えない",
            proposal="~/.ssh/config と ~/.ssh/rc の置き場と"
                     "形を確認する。読めない理由が分からない"
                     "間は増えていないとは扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-SSH-CONFIG-NEW",
        subject="ssh-config",
        summary=f"登録されていない SSH クライアント設定の"
                f"実行系指令が{len(new)}件ある (追加・書き換え)",
        proposal="自分で足した・直した指令なら orina init で"
                 "登録し直す。覚えがなければ、消す前に該当"
                 "指令を控えて承認後に取り除く",
        rollback="控えた指令を戻せば元に戻る",
        count=len(new))]


def check_dbus_services(baseline_path: str,
                        home: str = "") -> list:
    """D-Bus ユーザーサービスが登録済みの組だけかを見る。

    init は ~/.local/share/dbus-1/services 等の Name・
    Exec・SystemdService のハッシュを baseline へ登録する
    (0件でも登録済みとして残す)。以後にサービスを足されたり
    既存の Exec を書き換えられたりすると、その名前への
    セッションバス呼び出しでコマンドが起動されるまで
    永続化が見えないため、巡回で読み直し未登録の組の
    件数だけを boundary にする。中身は所見へ残さない。
    コメント等の通常の変更では鳴らさない。登録が無い旧
    baseline では沈黙し、減る分も沈黙する。読めない
    場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_dbus_services" not in baseline:
        return []
    known = set(baseline["known_dbus_services"])
    try:
        current = guardian.dbus_service_hashes(home=home)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-DBUS-SERVICE-UNKNOWN",
            subject="dbus-services",
            summary="D-Bus ユーザーサービスを確認できず、"
                    "未登録のサービスが無いとは言えない",
            proposal="~/.local/share/dbus-1/services の置き場と"
                     "形を確認する。読めない理由が分からない"
                     "間は増えていないとは扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-DBUS-SERVICE-NEW",
        subject="dbus-services",
        summary=f"登録されていない D-Bus ユーザーサービスの"
                f"実行系行が{len(new)}件ある (追加・書き換え)",
        proposal="自分で置いた・直したサービスなら orina init で"
                 "登録し直す。覚えがなければ、消す前に該当"
                 "サービスを控えて承認後に取り除く",
        rollback="控えたサービスを戻せば元に戻る",
        count=len(new))]


def check_desktop_entries(baseline_path: str,
                          home: str = "") -> list:
    """デスクトップ項目が登録済みの組だけかを見る。

    init は ~/.local/share/applications/*.desktop の
    Exec・TryExec・MimeType と ~/.config/mimeapps.list の
    既定・追加ハンドラのハッシュを baseline へ登録する
    (0件でも登録済みとして残す)。以後に項目を足されたり
    既存アプリの Exec を書き換えられたり、ファイル種別の
    既定ハンドラを変えられたりすると、ランチャーや
    ファイルを開く操作でコマンドが起動されるまで永続化が
    見えないため、巡回で読み直し未登録の組の件数だけを
    boundary にする。中身は所見へ残さない。コメント・
    Name 等の通常の変更では鳴らさない。登録が無い旧
    baseline では沈黙し、減る分も沈黙する。読めない
    場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_desktop_entries" not in baseline:
        return []
    known = set(baseline["known_desktop_entries"])
    try:
        current = guardian.desktop_entry_hashes(home=home)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-DESKTOP-ENTRY-UNKNOWN",
            subject="desktop-entries",
            summary="デスクトップ項目を確認できず、"
                    "未登録の項目が無いとは言えない",
            proposal="~/.local/share/applications と "
                     "~/.config/mimeapps.list の置き場と形を"
                     "確認する。読めない理由が分からない間は"
                     "増えていないとは扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-DESKTOP-ENTRY-NEW",
        subject="desktop-entries",
        summary=f"登録されていないデスクトップ項目の"
                f"実行系行が{len(new)}件ある (追加・書き換え)",
        proposal="自分で置いた・直した項目なら orina init で"
                 "登録し直す。覚えがなければ、消す前に該当"
                 "項目を控えて承認後に取り除く",
        rollback="控えた項目を戻せば元に戻る",
        count=len(new))]


def check_python_startup(baseline_path: str,
                         home: str = "") -> list:
    """Python 起動時実行が登録済みの組だけかを見る。

    init は user site の .pth の import 行と
    usercustomize.py / sitecustomize.py のハッシュを
    baseline へ登録する (0件でも登録済みとして残す)。
    以後に足されたり書き換えられたりすると、次に Python
    を使ったときにコードが実行されるまで永続化が見えない
    ため、巡回で読み直し未登録の組の件数だけを boundary
    にする。中身は所見へ残さない。.pth のパス行・
    コメント行の通常の変更では鳴らさない。登録が無い旧
    baseline では沈黙し、減る分も沈黙する。読めない
    場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_python_startup" not in baseline:
        return []
    known = set(baseline["known_python_startup"])
    try:
        current = guardian.python_startup_hashes(home=home)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-PYTHON-STARTUP-UNKNOWN",
            subject="python-startup",
            summary="Python 起動時実行の置き場を確認できず、"
                    "未登録の実行コードが無いとは言えない",
            proposal="~/.local/lib/python*/site-packages の"
                     "置き場と形を確認する。読めない理由が"
                     "分からない間は増えていないとは扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-PYTHON-STARTUP-NEW",
        subject="python-startup",
        summary=f"登録されていない Python 起動時実行の"
                f"組が{len(new)}件ある (追加・書き換え)",
        proposal="自分で置いた・直したものなら orina init で"
                 "登録し直す。覚えがなければ、消す前に該当"
                 "ファイルを控えて承認後に取り除く",
        rollback="控えたファイルを戻せば元に戻る",
        count=len(new))]


def check_native_messaging(baseline_path: str,
                           home: str = "") -> list:
    """Native Messaging ホスト定義が登録済みの組だけかを見る。

    init は Chromium 系・Firefox 系のホスト定義 JSON の
    name・path・許可一覧のハッシュを baseline へ登録する
    (0件でも登録済みとして残す)。以後に定義を足されたり
    既存定義の path を書き換えられたり、呼べる拡張機能を
    増やされたりすると、拡張機能が接続してローカル実行
    ファイルが起動されるまで永続化が見えないため、巡回で
    読み直し未登録の組の件数だけを boundary にする。
    中身は所見へ残さない。description 等の通常の変更では
    鳴らさない。登録が無い旧 baseline では沈黙し、減る分
    も沈黙する。読めない場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_native_messaging" not in baseline:
        return []
    known = set(baseline["known_native_messaging"])
    try:
        current = guardian.native_messaging_hashes(home=home)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-NATIVE-MESSAGING-UNKNOWN",
            subject="native-messaging",
            summary="Native Messaging ホスト定義を確認できず、"
                    "未登録の定義が無いとは言えない",
            proposal="~/.config/google-chrome/"
                     "NativeMessagingHosts と "
                     "~/.mozilla/native-messaging-hosts 等の"
                     "置き場と形を確認する。読めない理由が"
                     "分からない間は増えていないとは扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-NATIVE-MESSAGING-NEW",
        subject="native-messaging",
        summary=f"登録されていない Native Messaging ホスト"
                f"定義の組が{len(new)}件ある (追加・書き換え)",
        proposal="自分で置いた・直した定義なら orina init で"
                 "登録し直す。覚えがなければ、消す前に該当"
                 "定義を控えて承認後に取り除く",
        rollback="控えた定義を戻せば元に戻る",
        count=len(new))]


def check_fish_startup(baseline_path: str,
                       home: str = "") -> list:
    """fish 起動ファイルが登録済みの行だけかを見る。

    init は ~/.config/fish/config.fish・conf.d/*.fish・
    functions/*.fish の有効行のハッシュを baseline へ登録
    する (0件でも登録済みとして残す)。以後に行を足されたり
    既存行を書き換えられたり、functions へ同名コマンドを
    置かれたりすると、次に fish を開くまで永続化が見えない
    ため、巡回で読み直し未登録の行の件数だけを boundary に
    する。行の中身は所見へ残さない。登録が無い旧 baseline
    では沈黙し、行が減る分も沈黙する。読めない場合は
    UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_fish_startup" not in baseline:
        return []
    known = set(baseline["known_fish_startup"])
    try:
        current = guardian.fish_startup_hashes(home=home)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-FISH-STARTUP-UNKNOWN",
            subject="fish-startup",
            summary="fish 起動ファイルを確認できず、未登録の"
                    "行が無いとは言えない",
            proposal="~/.config/fish の置き場と形を確認する。"
                     "読めない理由が分からない間は増えて"
                     "いないとは扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [line for line in current if line not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-FISH-STARTUP-NEW",
        subject="fish-startup",
        summary=f"登録されていない fish 起動ファイルの行が"
                f"{len(new)}件ある (追加・書き換え)",
        proposal="自分で足した・直した行なら orina init で"
                 "登録し直す。覚えがなければ、消す前に該当行を"
                 "控えて承認後に取り除く",
        rollback="控えた行を戻せば元に戻る",
        count=len(new))]


def check_gradle_init(baseline_path: str,
                      home: str = "") -> list:
    """Gradle 初期化スクリプトが登録済みの行だけかを見る。

    init は ~/.gradle/init.gradle・init.gradle.kts と
    init.d/*.gradle・*.gradle.kts の有効行のハッシュを
    baseline へ登録する (0件でも登録済みとして残す)。以後に
    行を足されたり既存行を書き換えられたりすると、次に
    Gradle を実行するまで永続化が見えないため、巡回で
    読み直し未登録の行の件数だけを boundary にする。行の
    中身は所見へ残さない。登録が無い旧 baseline では沈黙し、
    行が減る分も沈黙する。読めない場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_gradle_init" not in baseline:
        return []
    known = set(baseline["known_gradle_init"])
    try:
        current = guardian.gradle_init_hashes(home=home)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-GRADLE-INIT-UNKNOWN",
            subject="gradle-init",
            summary="Gradle 初期化スクリプトを確認できず、"
                    "未登録の行が無いとは言えない",
            proposal="~/.gradle の置き場と形を確認する。"
                     "読めない理由が分からない間は増えて"
                     "いないとは扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [line for line in current if line not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-GRADLE-INIT-NEW",
        subject="gradle-init",
        summary=f"登録されていない Gradle 初期化スクリプトの"
                f"行が{len(new)}件ある (追加・書き換え)",
        proposal="自分で足した・直した行なら orina init で"
                 "登録し直す。覚えがなければ、消す前に該当行を"
                 "控えて承認後に取り除く",
        rollback="控えた行を戻せば元に戻る",
        count=len(new))]


def check_editor_startup(baseline_path: str,
                         home: str = "") -> list:
    """エディタ起動ファイルが登録済みの行だけかを見る。

    init は ~/.vimrc・nvim の init/plugin・Emacs の init の
    有効行のハッシュを baseline へ登録する (0件でも登録済み
    として残す)。以後に行を足されたり既存行を書き換え
    られたりすると、次にエディタを開くまで永続化が見えない
    ため、巡回で読み直し未登録の行の件数だけを boundary に
    する。行の中身は所見へ残さない。登録が無い旧 baseline
    では沈黙し、行が減る分も沈黙する。読めない場合は
    UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_editor_startup" not in baseline:
        return []
    known = set(baseline["known_editor_startup"])
    try:
        current = guardian.editor_startup_hashes(home=home)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-EDITOR-STARTUP-UNKNOWN",
            subject="editor-startup",
            summary="エディタ起動ファイルを確認できず、"
                    "未登録の行が無いとは言えない",
            proposal="~/.vimrc・~/.config/nvim・~/.emacs.d "
                     "等の置き場と形を確認する。読めない"
                     "理由が分からない間は増えていないとは"
                     "扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [line for line in current if line not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-EDITOR-STARTUP-NEW",
        subject="editor-startup",
        summary=f"登録されていないエディタ起動ファイルの"
                f"行が{len(new)}件ある (追加・書き換え)",
        proposal="自分で足した・直した行なら orina init で"
                 "登録し直す。覚えがなければ、消す前に該当行を"
                 "控えて承認後に取り除く",
        rollback="控えた行を戻せば元に戻る",
        count=len(new))]


def check_terminal_startup(baseline_path: str,
                           home: str = "") -> list:
    """tmux/screen 起動ファイルが登録済みの行だけかを見る。

    init は ~/.tmux.conf・~/.config/tmux/tmux.conf・
    ~/.screenrc の有効行のハッシュを baseline へ登録する
    (0件でも登録済みとして残す)。以後に行を足されたり
    既存行を書き換えられたりすると、次に開くまで永続化が
    見えないため、巡回で読み直し未登録の行の件数だけを
    boundary にする。行の中身は所見へ残さない。登録が
    無い旧 baseline では沈黙し、行が減る分も沈黙する。
    読めない場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_terminal_startup" not in baseline:
        return []
    known = set(baseline["known_terminal_startup"])
    try:
        current = guardian.terminal_startup_hashes(home=home)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-TERMINAL-STARTUP-UNKNOWN",
            subject="terminal-startup",
            summary="tmux/screen 起動ファイルを確認できず、"
                    "未登録の行が無いとは言えない",
            proposal="~/.tmux.conf・~/.config/tmux・"
                     "~/.screenrc の置き場と形を確認する。"
                     "読めない理由が分からない間は増えて"
                     "いないとは扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [line for line in current if line not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-TERMINAL-STARTUP-NEW",
        subject="terminal-startup",
        summary=f"登録されていない tmux/screen 起動ファイルの"
                f"行が{len(new)}件ある (追加・書き換え)",
        proposal="自分で足した・直した行なら orina init で"
                 "登録し直す。覚えがなければ、消す前に該当行を"
                 "控えて承認後に取り除く",
        rollback="控えた行を戻せば元に戻る",
        count=len(new))]

def check_credential_exec(baseline_path: str,
                          home: str = "") -> list:
    """クラウドCLI資格情報の実行系設定が登録済みだけかを見る。

    init は ~/.aws/config の credential_process、
    ~/.kube/config の exec プラグイン、~/.docker/config.json
    等の credential helper のハッシュを baseline へ登録する
    (0件でも登録済みとして残す)。以後に足されたり書き換え
    られたりすると、次にCLIを使うまで永続化が見えないため、
    巡回で読み直し未登録の組の件数だけを boundary にする。
    中身は所見へ残さない。登録が無い旧 baseline では沈黙し、
    減る分も沈黙する。読めない場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_credential_exec" not in baseline:
        return []
    known = set(baseline["known_credential_exec"])
    try:
        current = guardian.credential_exec_hashes(home=home)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-CREDENTIAL-EXEC-UNKNOWN",
            subject="credential-exec",
            summary="クラウドCLI資格情報の実行系設定を"
                    "確認できず、未登録の設定が無いとは"
                    "言えない",
            proposal="~/.aws/config・~/.kube/config・"
                     "~/.docker/config.json 等の置き場と形を"
                     "確認する。読めない理由が分からない間は"
                     "増えていないとは扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-CREDENTIAL-EXEC-NEW",
        subject="credential-exec",
        summary=f"登録されていないクラウドCLI資格情報の"
                f"実行系設定が{len(new)}件ある (追加・書き換え)",
        proposal="自分で足した・直した設定なら orina init で"
                 "登録し直す。覚えがなければ、消す前に該当"
                 "設定を控えて承認後に取り除く",
        rollback="控えた設定を戻せば元に戻る",
        count=len(new))]



def check_session_startup(baseline_path: str,
                          home: str = "") -> list:
    """ログイン時起動スクリプトが登録済みだけかを見る。

    init は ~/.xprofile・~/.xinitrc・plasma-workspace の
    env/shutdown・autostart-scripts の有効行のハッシュを
    baseline へ登録する (0件でも登録済みとして残す)。
    以後に足されたり書き換えられたりすると、次のログイン
    まで永続化が見えないため、巡回で読み直し未登録の行の
    件数だけを boundary にする。中身は所見へ残さない。
    登録が無い旧 baseline では沈黙し、減る分も沈黙する。
    読めない場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_session_startup" not in baseline:
        return []
    known = set(baseline["known_session_startup"])
    try:
        current = guardian.session_startup_hashes(home=home)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-SESSION-STARTUP-UNKNOWN",
            subject="session-startup",
            summary="ログイン時起動スクリプトを確認できず、"
                    "未登録の行が無いとは言えない",
            proposal="~/.xprofile・~/.xinitrc・"
                     "~/.config/plasma-workspace 等の置き場と"
                     "形を確認する。読めない理由が分からない"
                     "間は増えていないとは扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-SESSION-STARTUP-NEW",
        subject="session-startup",
        summary=f"登録されていないログイン時起動スクリプトの"
                f"行が{len(new)}件ある (追加・書き換え)",
        proposal="自分で足した・直した行なら orina init で"
                 "登録し直す。覚えがなければ、消す前に該当"
                 "スクリプトを控えて承認後に取り除く",
        rollback="控えたスクリプトを戻せば元に戻る",
        count=len(new))]



def check_systemd_generators(baseline_path: str,
                             home: str = "") -> list:
    """systemd user generator が登録済みだけかを見る。

    init は ~/.config/systemd/user-generators と
    user-environment-generators の実行ファイルの
    ハッシュを baseline へ登録する (0件でも登録済み
    として残す)。以後に足されたり書き換えられたり
    すると、次のログインまで永続化が見えないため、
    巡回で読み直し未登録の組の件数だけを boundary に
    する。中身は所見へ残さない。登録が無い旧 baseline
    では沈黙し、減る分も沈黙する。読めない場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_systemd_generators" not in baseline:
        return []
    known = set(baseline["known_systemd_generators"])
    try:
        current = guardian.systemd_generators_hashes(home=home)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-SYSTEMD-GENERATOR-UNKNOWN",
            subject="systemd-generators",
            summary="systemd user generator を確認できず、"
                    "未登録の実行ファイルが無いとは言えない",
            proposal="~/.config/systemd/user-generators と"
                     "user-environment-generators の置き場と"
                     "形を確認する。読めない理由が分からない"
                     "間は増えていないとは扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-SYSTEMD-GENERATOR-NEW",
        subject="systemd-generators",
        summary=f"登録されていない systemd user generator が"
                f"{len(new)}件ある (追加・書き換え)",
        proposal="自分で足した・直したものなら orina init で"
                 "登録し直す。覚えがなければ、消す前に該当"
                 "ファイルを控えて承認後に取り除く",
        rollback="控えたファイルを戻せば元に戻る",
        count=len(new))]



def check_package_config(baseline_path: str,
                         home: str = "") -> list:
    """パッケージ取得先設定が登録済みだけかを見る。

    init は pip・uv・npm・Cargo・RubyGems・conda の
    取得先設定のハッシュを baseline へ登録する (0件でも
    登録済みとして残す)。以後に取得先を足されたり
    書き換えられたりすると、次に install するときに
    攻撃者の配布元から取り込むため、巡回で読み直し
    未登録の組の件数だけを boundary にする。中身は
    所見へ残さない。登録が無い旧 baseline では沈黙し、
    減る分も沈黙する。読めない場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_package_config" not in baseline:
        return []
    known = set(baseline["known_package_config"])
    try:
        current = guardian.package_config_hashes(home=home)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-PACKAGE-CONFIG-UNKNOWN",
            subject="package-config",
            summary="パッケージ取得先設定を確認できず、"
                    "未登録の取得先が無いとは言えない",
            proposal="pip・uv・npm・Cargo・RubyGems・conda の"
                     "設定ファイルの置き場と形を確認する。"
                     "読めない理由が分からない間は増えて"
                     "いないとは扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-PACKAGE-CONFIG-NEW",
        subject="package-config",
        summary=f"登録されていないパッケージ取得先設定が"
                f"{len(new)}件ある (追加・書き換え)",
        proposal="自分で足した・直した取得先なら orina init で"
                 "登録し直す。覚えがなければ、次に install "
                 "する前に該当設定を控えて承認後に取り除く",
        rollback="控えた設定を戻せば元に戻る",
        count=len(new))]


def check_alt_shell_startup(baseline_path: str,
                            home: str = "") -> list:
    """PowerShell・Nushell 等の起動行が登録済みだけかを見る。

    init は PowerShell プロファイル・Nushell config/env・
    xonsh・Elvish 起動ファイルの有効行のハッシュを baseline
    へ登録する (0件でも登録済みとして残す)。以後に足されたり
    書き換えられたりすると、次にそのシェルを開いたときに
    コードが実行されるため、巡回で読み直し未登録の行の件数
    だけを boundary にする。中身は所見へ残さない。登録が
    無い旧 baseline では沈黙し、減る分も沈黙する。読めない
    場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_alt_shell_startup" not in baseline:
        return []
    known = set(baseline["known_alt_shell_startup"])
    try:
        current = guardian.alt_shell_startup_hashes(home=home)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-ALT-SHELL-STARTUP-UNKNOWN",
            subject="alt-shell-startup",
            summary="PowerShell・Nushell・xonsh・Elvish "
                    "起動ファイルを確認できず、未登録の行が"
                    "無いとは言えない",
            proposal="PowerShell プロファイル・Nushell "
                     "config.nu 等の置き場と形を確認する。"
                     "読めない理由が分からない間は増えて"
                     "いないとは扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-ALT-SHELL-STARTUP-NEW",
        subject="alt-shell-startup",
        summary=f"登録されていない PowerShell・Nushell・"
                f"xonsh・Elvish 起動行が{len(new)}件ある "
                f"(追加・書き換え)",
        proposal="自分で足した・直した行なら orina init で"
                 "登録し直す。覚えがなければ、次にその"
                 "シェルを開く前に該当ファイルを控えて"
                 "承認後に取り除く",
        rollback="控えたファイルを戻せば元に戻る",
        count=len(new))]


def check_windows_autostart(baseline_path: str,
                            home: str = "") -> list:
    """Windows 自動起動項目が登録済みだけかを見る。

    init はレジストリ Run/RunOnce とスタートアップ
    フォルダの項目のハッシュを baseline へ登録する
    (0件でも登録済みとして残す)。以後に足されたり
    書き換えられたりすると、次のログインでコードが
    実行されるため、巡回で読み直し未登録の項目の件数
    だけを boundary にする。中身は所見へ残さない。
    登録が無い旧 baseline では沈黙し、減る分も沈黙する。
    読めない場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_windows_autostart" not in baseline:
        return []
    known = set(baseline["known_windows_autostart"])
    try:
        current = guardian.windows_autostart_hashes(home=home)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-WINDOWS-AUTOSTART-UNKNOWN",
            subject="windows-autostart",
            summary="Windows 自動起動項目 (レジストリ "
                    "Run/RunOnce・スタートアップフォルダ) "
                    "を確認できず、未登録の項目が無いとは"
                    "言えない",
            proposal="Run/RunOnce キーとスタートアップ"
                     "フォルダの置き場と形を確認する。"
                     "読めない理由が分からない間は増えて"
                     "いないとは扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-WINDOWS-AUTOSTART-NEW",
        subject="windows-autostart",
        summary=f"登録されていない Windows 自動起動項目が"
                f"{len(new)}件ある (追加・書き換え)",
        proposal="自分で足した・直した項目なら orina init で"
                 "登録し直す。覚えがなければ、次のログイン"
                 "前に該当項目を控えて承認後に取り除く",
        rollback="控えた項目を戻せば元に戻る",
        count=len(new))]


def check_windows_tasks(baseline_path: str,
                        home: str = "") -> list:
    """Windows タスク定義が登録済みだけかを見る。

    init はタスクスケジューラ定義 (System32\\Tasks 配下) の
    実行に効く部分のハッシュを baseline へ登録する (0件でも
    登録済みとして残す)。以後にタスクを足されたり既存
    タスクの実行内容・トリガーを書き換えられたりすると、
    次のトリガーでコードが実行されるため、巡回で読み直し
    未登録の定義の件数だけを boundary にする。中身は所見へ
    残さない。登録が無い旧 baseline では沈黙し、減る分も
    沈黙する。読めない場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_windows_tasks" not in baseline:
        return []
    known = set(baseline["known_windows_tasks"])
    try:
        current = guardian.windows_tasks_hashes(home=home)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-WINDOWS-TASKS-UNKNOWN",
            subject="windows-tasks",
            summary="Windows タスクスケジューラ定義 "
                    "(System32\\Tasks) を確認できず、"
                    "未登録のタスクが無いとは言えない",
            proposal="System32\\Tasks の置き場と形を確認する。"
                     "読めない理由が分からない間は増えて"
                     "いないとは扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-WINDOWS-TASKS-NEW",
        subject="windows-tasks",
        summary=f"登録されていない Windows タスク定義が"
                f"{len(new)}件ある (追加・書き換え)",
        proposal="自分で足した・直したタスクなら orina init で"
                 "登録し直す。覚えがなければ、次のトリガー"
                 "前に該当タスクを控えて承認後に取り除く",
        rollback="控えたタスクを戻せば元に戻る",
        count=len(new))]


def check_windows_services(baseline_path: str,
                           registry_entries=None) -> list:
    """Windows サービス登録が登録済みだけかを見る。

    init はサービス登録 (HKLM\\SYSTEM\\CurrentControlSet\\
    Services) の実行に効く項目のハッシュを baseline へ登録
    する (0件でも登録済みとして残す)。以後にサービスを
    足されたり既存サービスの ImagePath・Start・実行主体を
    書き換えられたりすると、次の起動で強い権限のコードが
    実行されるため、巡回で読み直し未登録の登録の件数だけを
    boundary にする。中身は所見へ残さない。登録が無い旧
    baseline では沈黙し、減る分も沈黙する。読めない場合は
    UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_windows_services" not in baseline:
        return []
    known = set(baseline["known_windows_services"])
    try:
        current = guardian.windows_services_hashes(
            registry_entries=registry_entries)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-WINDOWS-SERVICES-UNKNOWN",
            subject="windows-services",
            summary="Windows サービス登録を確認できず、"
                    "未登録のサービスが無いとは言えない",
            proposal="サービス登録の置き場と形を確認する。"
                     "読めない理由が分からない間は増えて"
                     "いないとは扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-WINDOWS-SERVICES-NEW",
        subject="windows-services",
        summary=f"登録されていない Windows サービス登録が"
                f"{len(new)}件ある (追加・書き換え)",
        proposal="自分で足した・直したサービスなら orina "
                 "init で登録し直す。覚えがなければ、次の"
                 "起動前に該当サービスを控えて承認後に"
                 "取り除く",
        rollback="控えたサービスを戻せば元に戻る",
        count=len(new))]


def check_windows_registry_persistence(baseline_path: str,
                                       registry_entries=None) -> list:
    """Windows レジストリ永続化項目が登録済みだけかを見る。

    init は Winlogon・IFEO Debugger・AppInit_DLLs・
    Active Setup・BootExecute・LSA パッケージのハッシュを
    baseline へ登録する (0件でも登録済みとして残す)。
    以後に足されたり書き換えられたりすると、次のログイン・
    起動・対象プログラム起動でコードが実行されるため、
    巡回で読み直し未登録の項目の件数だけを boundary に
    する。中身は所見へ残さない。登録が無い旧 baseline
    では沈黙し、減る分も沈黙する。読めない場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_windows_registry_persistence" not in baseline:
        return []
    known = set(baseline["known_windows_registry_persistence"])
    try:
        current = guardian.windows_registry_persistence_hashes(
            registry_entries=registry_entries)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-WINDOWS-REGISTRY-PERSISTENCE-UNKNOWN",
            subject="windows-registry-persistence",
            summary="Windows レジストリ永続化項目 "
                    "(Winlogon・IFEO・AppInit_DLLs 等) "
                    "を確認できず、未登録の項目が無いとは"
                    "言えない",
            proposal="Winlogon・IFEO・AppInit_DLLs 等の"
                     "置き場と形を確認する。読めない理由が"
                     "分からない間は増えていないとは扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-WINDOWS-REGISTRY-PERSISTENCE-NEW",
        subject="windows-registry-persistence",
        summary=f"登録されていない Windows レジストリ"
                f"永続化項目が{len(new)}件ある (追加・書き換え)",
        proposal="自分で足した・直した項目なら orina init で"
                 "登録し直す。覚えがなければ、次のログイン・"
                 "起動前に該当項目を控えて承認後に取り除く",
        rollback="控えた項目を戻せば元に戻る",
        count=len(new))]


def check_windows_wmi_persistence(baseline_path: str,
                                  wmi_entries=None) -> list:
    """Windows WMI イベント購読が登録済みだけかを見る。

    init は WMI イベント購読 (フィルター・コンシューマー・
    バインディング) のハッシュを baseline へ登録する
    (0件でも登録済みとして残す)。以後に購読を足されたり
    実行内容を書き換えられたりすると、条件が成立するたび
    にコマンド・スクリプトが実行されるため、巡回で読み
    直し未登録の購読の件数だけを boundary にする。中身は
    所見へ残さない。登録が無い旧 baseline では沈黙し、
    減る分も沈黙する。読めない場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_windows_wmi_persistence" not in baseline:
        return []
    known = set(baseline["known_windows_wmi_persistence"])
    try:
        current = guardian.windows_wmi_persistence_hashes(
            wmi_entries=wmi_entries)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-WINDOWS-WMI-PERSISTENCE-UNKNOWN",
            subject="windows-wmi-persistence",
            summary="Windows WMI イベント購読を確認できず、"
                    "未登録の購読が無いとは言えない",
            proposal="root\\subscription のフィルター・"
                     "コンシューマー・バインディングの形を"
                     "確認する。読めない理由が分からない間は"
                     "増えていないとは扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-WINDOWS-WMI-PERSISTENCE-NEW",
        subject="windows-wmi-persistence",
        summary=f"登録されていない Windows WMI イベント"
                f"購読が{len(new)}件ある (追加・書き換え)",
        proposal="自分で足した・直した購読なら orina init で"
                 "登録し直す。覚えがなければ、条件が成立"
                 "する前に該当購読を控えて承認後に取り除く",
        rollback="控えた購読を戻せば元に戻る",
        count=len(new))]


def check_ld_preload(baseline_path: str, preload_path=None,
                     conf_paths=None) -> list:
    """ld.so.preload・検索パスが登録済みだけかを見る。

    init は /etc/ld.so.preload の項目 (実体の中身込み) と
    /etc/ld.so.conf・ld.so.conf.d/*.conf の検索パスの
    ハッシュを baseline へ登録する (0件でも登録済みとして
    残す)。以後に足されたり書き換えられたりすると、動的
    リンクする全プログラムへライブラリが注入される・
    解決先が変わるため、巡回で読み直し未登録の項目の件数
    だけを boundary にする。中身・パスは所見へ残さない。
    登録が無い旧 baseline では沈黙し、減る分も沈黙する。
    読めない場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_ld_preload" not in baseline:
        return []
    known = set(baseline["known_ld_preload"])
    try:
        current = guardian.ld_preload_hashes(
            preload_path=preload_path, conf_paths=conf_paths)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-LD-PRELOAD-UNKNOWN",
            subject="ld-preload",
            summary="ld.so.preload・ld.so.conf 検索パスを"
                    "確認できず、未登録の項目が無いとは"
                    "言えない",
            proposal="ld.so.preload・ld.so.conf の置き場と"
                     "形を確認する。読めない理由が分からない"
                     "間は増えていないとは扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-LD-PRELOAD-NEW",
        subject="ld-preload",
        summary=f"登録されていない ld.so.preload・検索パス"
                f"項目が{len(new)}件ある (追加・書き換え)",
        proposal="自分で足した・直した項目なら orina init で"
                 "登録し直す。覚えがなければ、該当項目を"
                 "控えて承認後に取り除く",
        rollback="控えた項目を戻せば元に戻る",
        count=len(new))]



def check_system_cron(baseline_path: str, etc_dir=None) -> list:
    """/etc 配下のシステム cron が登録済みだけかを見る。

    init は /etc/crontab・/etc/cron.d/*・/etc/anacrontab の
    有効行と cron.hourly / daily / weekly / monthly 配下の
    実行スクリプトのハッシュを baseline へ登録する (0件でも
    登録済みとして残す)。以後に足されたり書き換えられた
    りすると root 等で定期実行されるため、巡回で読み直し
    未登録の項目の件数だけを boundary にする。中身・名前は
    所見へ残さない。登録が無い旧 baseline では沈黙し、減る
    分も沈黙する。読めない場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_system_cron" not in baseline:
        return []
    known = set(baseline["known_system_cron"])
    try:
        current = guardian.system_cron_hashes(etc_dir=etc_dir)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-SYSTEM-CRON-UNKNOWN",
            subject="system-cron",
            summary="システム cron を確認できず、未登録の"
                    "項目が無いとは言えない",
            proposal="/etc/crontab・cron.d・定期ディレクトリ"
                     "の置き場と形を確認する。読めない理由が"
                     "分からない間は増えていないとは扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-SYSTEM-CRON-NEW",
        subject="system-cron",
        summary=f"登録されていないシステム cron 項目が"
                f"{len(new)}件ある (追加・書き換え)",
        proposal="自分で足した・直した項目なら orina init で"
                 "登録し直す。覚えがなければ、実行時刻が"
                 "来る前に該当項目を控えて承認後に取り除く",
        rollback="控えた項目を戻せば元に戻る",
        count=len(new))]



def check_system_units(baseline_path: str, dirs=None) -> list:
    """/etc 等のシステム systemd ユニットが登録済みだけか。

    init は /etc/systemd/system と /usr/local/lib/systemd/
    system のユニット・有効化リンク・drop-in のハッシュを
    baseline へ登録する (0件でも登録済みとして残す)。以後
    に足されたり書き換えられたりすると root 等で起動・定期
    実行されるため、巡回で読み直し未登録の項目の件数だけ
    を boundary にする。中身・名前は所見へ残さない。登録が
    無い旧 baseline では沈黙し、減る分も沈黙する。読めない
    場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_system_units" not in baseline:
        return []
    known = set(baseline["known_system_units"])
    try:
        current = guardian.system_unit_hashes(dirs=dirs)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-SYSTEM-UNIT-UNKNOWN",
            subject="system-units",
            summary="システム systemd ユニットを確認できず、"
                    "未登録の項目が無いとは言えない",
            proposal="/etc/systemd/system 等の置き場と形を"
                     "確認する。読めない理由が分からない間は"
                     "増えていないとは扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-SYSTEM-UNIT-NEW",
        subject="system-units",
        summary=f"登録されていないシステム systemd ユニット"
                f"項目が{len(new)}件ある (追加・書き換え)",
        proposal="自分で足した・直した項目なら orina init で"
                 "登録し直す。覚えがなければ、次の起動・"
                 "トリガーが来る前に該当項目を控えて承認後に"
                 "取り除く",
        rollback="控えた項目を戻せば元に戻る",
        count=len(new))]


def check_pam_config(baseline_path: str, etc_dir=None) -> list:
    """/etc/pam.d 等の PAM 設定が登録済みだけかを見る。

    init は /etc/pam.d/*・/etc/pam.conf・/etc/security の
    設定行と namespace.init のハッシュを baseline へ登録
    する (0件でも登録済みとして残す)。以後に pam_exec や
    絶対パスのモジュールを足されたり制御フラグを書き換え
    られたりすると、次の認証で任意コマンドが実行されたり
    認証を迂回されたりするため、巡回で読み直し未登録の
    項目の件数だけを boundary にする。中身・名前は所見へ
    残さない。登録が無い旧 baseline では沈黙し、減る分も
    沈黙する。読めない場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_pam_config" not in baseline:
        return []
    known = set(baseline["known_pam_config"])
    try:
        current = guardian.pam_config_hashes(etc_dir=etc_dir)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-PAM-CONFIG-UNKNOWN",
            subject="pam-config",
            summary="PAM 設定 (/etc/pam.d・/etc/security) を"
                    "確認できず、未登録の項目が無いとは"
                    "言えない",
            proposal="/etc/pam.d・/etc/security の置き場と形を"
                     "確認する。読めない理由が分からない間は"
                     "増えていないとは扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-PAM-CONFIG-NEW",
        subject="pam-config",
        summary=f"登録されていない PAM 設定項目が{len(new)}件"
                f"ある (追加・書き換え)",
        proposal="自分で足した・直した項目なら orina init で"
                 "登録し直す。覚えがなければ、次の認証が"
                 "来る前に該当行を控えて承認後に取り除く",
        rollback="控えた行を戻せば元に戻る",
        count=len(new))]


def check_sudoers_config(baseline_path: str, etc_dir=None) -> list:
    """/etc/sudoers 等の sudoers が登録済みだけかを見る。

    init は /etc/sudoers と /etc/sudoers.d/* の有効行の
    ハッシュを baseline へ登録する (0件でも登録済みとして
    残す)。以後に NOPASSWD のような行を足されたり既存行を
    書き換えられたりすると、次の sudo で無言で root 権限が
    開くため、巡回で読み直し未登録の項目の件数だけを
    boundary にする。中身・名前は所見へ残さない。登録が
    無い旧 baseline では沈黙し、減る分も沈黙する。読めない
    場合は UNKNOWN (ただし通常の 0440 で読めないファイルは
    置き場・名前・サイズ等の組で見るため UNKNOWN には
    ならない)。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_sudoers_config" not in baseline:
        return []
    known = set(baseline["known_sudoers_config"])
    try:
        current = guardian.sudoers_config_hashes(
            etc_dir=etc_dir)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-SUDOERS-CONFIG-UNKNOWN",
            subject="sudoers-config",
            summary="sudoers (/etc/sudoers・/etc/sudoers.d) を"
                    "確認できず、未登録の項目が無いとは"
                    "言えない",
            proposal="/etc/sudoers・/etc/sudoers.d の置き場と"
                     "形を確認する。読めない理由が分からない"
                     "間は増えていないとは扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-SUDOERS-CONFIG-NEW",
        subject="sudoers-config",
        summary=f"登録されていない sudoers 項目が{len(new)}件"
                f"ある (追加・書き換え)",
        proposal="自分で足した・直した項目なら orina init で"
                 "登録し直す。覚えがなければ、次の sudo が"
                 "来る前に該当行を控えて承認後に取り除く",
        rollback="控えた行を戻せば元に戻る",
        count=len(new))]


def check_privileged_accounts(baseline_path: str,
                              etc_dir=None) -> list:
    """/etc/passwd・/etc/group の特権項目が登録済みだけかを見る。

    init は uid 0 とログイン可能なアカウント、特権グループの
    メンバー集合のハッシュを baseline へ登録する (0件でも
    登録済みとして残す)。以後に uid 0 のアカウントや特権
    グループのメンバーを足されると、次のログインから無言で
    特権が開くため、巡回で読み直し未登録の項目の件数だけを
    boundary にする。名前・メンバーは所見へ残さない。登録が
    無い旧 baseline では沈黙し、減る分も沈黙する。読めない
    場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_privileged_accounts" not in baseline:
        return []
    known = set(baseline["known_privileged_accounts"])
    try:
        current = guardian.privileged_account_hashes(
            etc_dir=etc_dir)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-PRIVILEGED-ACCOUNT-UNKNOWN",
            subject="privileged-accounts",
            summary="/etc/passwd・/etc/group を確認できず、"
                    "未登録の特権アカウント項目が無いとは"
                    "言えない",
            proposal="/etc/passwd・/etc/group の置き場と形を"
                     "確認する。読めない理由が分からない間は"
                     "増えていないとは扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-PRIVILEGED-ACCOUNT-NEW",
        subject="privileged-accounts",
        summary=f"登録されていない特権アカウント項目が"
                f"{len(new)}件ある (追加・書き換え)",
        proposal="自分で足した・直した項目なら orina init で"
                 "登録し直す。覚えがなければ、次のログインが"
                 "来る前に該当行を控えて承認後に取り除く",
        rollback="控えた行を戻せば元に戻る",
        count=len(new))]


def check_udev_rules(baseline_path: str, etc_dir=None) -> list:
    """udev ルールの有効行が登録済みだけかを見る。

    init は /etc・/run・/usr/local/lib の udev/rules.d/*.rules
    の有効行のハッシュを baseline へ登録する (0件でも登録済み
    として残す)。以後に RUN+= 等の行を足されると、次の
    デバイスイベントで root として無言でコマンドが走るため、
    巡回で読み直し未登録の項目の件数だけを boundary にする。
    中身・名前は所見へ残さない。登録が無い旧 baseline では
    沈黙し、減る分も沈黙する。読めない場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_udev_rules" not in baseline:
        return []
    known = set(baseline["known_udev_rules"])
    try:
        current = guardian.udev_rule_hashes(etc_dir=etc_dir)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-UDEV-RULE-UNKNOWN",
            subject="udev-rules",
            summary="udev ルールを確認できず、未登録の項目が"
                    "無いとは言えない",
            proposal="udev/rules.d の置き場と形を確認する。"
                     "読めない理由が分からない間は増えて"
                     "いないとは扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-UDEV-RULE-NEW",
        subject="udev-rules",
        summary=f"登録されていない udev ルール項目が"
                f"{len(new)}件ある (追加・書き換え)",
        proposal="自分で足した・直した項目なら orina init で"
                 "登録し直す。覚えがなければ、次のデバイス"
                 "イベントが来る前に該当行を控えて承認後に"
                 "取り除く",
        rollback="控えた行を戻せば元に戻る",
        count=len(new))]


def check_kernel_module_config(baseline_path: str,
                               etc_dir=None) -> list:
    """カーネルモジュール設定の有効行が登録済みだけかを見る。

    init は modprobe.d・modules-load.d・/etc/modules の有効行の
    ハッシュを baseline へ登録する (0件でも登録済みとして
    残す)。以後に install 行等を足されると、モジュール
    読み込み・起動時に root として無言でコマンドが走るため、
    巡回で読み直し未登録の項目の件数だけを boundary にする。
    中身・名前は所見へ残さない。登録が無い旧 baseline では
    沈黙し、減る分も沈黙する。読めない場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_kernel_module_config" not in baseline:
        return []
    known = set(baseline["known_kernel_module_config"])
    try:
        current = guardian.kernel_module_config_hashes(
            etc_dir=etc_dir)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-KERNEL-MODULE-CONFIG-UNKNOWN",
            subject="kernel-module-config",
            summary="カーネルモジュール設定を確認できず、"
                    "未登録の項目が無いとは言えない",
            proposal="modprobe.d・modules-load.d の置き場と形を"
                     "確認する。読めない理由が分からない間は"
                     "増えていないとは扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-KERNEL-MODULE-CONFIG-NEW",
        subject="kernel-module-config",
        summary=f"登録されていないカーネルモジュール設定項目が"
                f"{len(new)}件ある (追加・書き換え)",
        proposal="自分で足した・直した項目なら orina init で"
                 "登録し直す。覚えがなければ、再起動や"
                 "モジュール読み込みが起きる前に該当行を"
                 "控えて承認後に取り除く",
        rollback="控えた行を戻せば元に戻る",
        count=len(new))]

def check_apt_config(baseline_path: str, etc_dir=None) -> list:
    """apt 設定の有効行が登録済みだけかを見る。

    init は /etc/apt/apt.conf・apt.conf.d の有効行のハッシュを
    baseline へ登録する (0件でも登録済みとして残す)。以後に
    DPkg::Pre-Invoke 等のフック行を足されると、次に apt を
    実行したときに root として無言でコマンドが走るため、巡回で
    読み直し未登録の項目の件数だけを boundary にする。中身・
    名前は所見へ残さない。登録が無い旧 baseline では沈黙し、
    減る分も沈黙する。読めない場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_apt_config" not in baseline:
        return []
    known = set(baseline["known_apt_config"])
    try:
        current = guardian.apt_config_hashes(etc_dir=etc_dir)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-APT-CONFIG-UNKNOWN",
            subject="apt-config",
            summary="apt 設定を確認できず、未登録の項目が"
                    "無いとは言えない",
            proposal="apt.conf・apt.conf.d の置き場と形を"
                     "確認する。読めない理由が分からない間は"
                     "増えていないとは扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-APT-CONFIG-NEW",
        subject="apt-config",
        summary=f"登録されていない apt 設定項目が"
                f"{len(new)}件ある (追加・書き換え)",
        proposal="自分で足した・直した項目なら orina init で"
                 "登録し直す。覚えがなければ、apt を実行する"
                 "前に該当行を控えて承認後に取り除く",
        rollback="控えた行を戻せば元に戻る",
        count=len(new))]

def check_system_shell_startup(baseline_path: str,
                               etc_dir=None) -> list:
    """システム共通シェル起動ファイルの有効行が登録済みだけか。

    init は /etc/profile・profile.d・bash.bashrc・zsh・fish の
    有効行のハッシュを baseline へ登録する (0件でも登録済み
    として残す)。以後に行を足されると root を含む全ユーザーの
    次回ログイン・シェル起動で無言でコマンドが走るため、巡回で
    読み直し未登録の項目の件数だけを boundary にする。中身・
    名前は所見へ残さない。登録が無い旧 baseline では沈黙し、
    減る分も沈黙する。読めない場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_system_shell_startup" not in baseline:
        return []
    known = set(baseline["known_system_shell_startup"])
    try:
        current = guardian.system_shell_startup_hashes(
            etc_dir=etc_dir)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-SYSTEM-SHELL-STARTUP-UNKNOWN",
            subject="system-shell-startup",
            summary="システム共通シェル起動ファイルを確認"
                    "できず、未登録の項目が無いとは言えない",
            proposal="/etc/profile・profile.d・bash.bashrc・"
                     "zsh・fish の置き場と形を確認する。"
                     "読めない理由が分からない間は増えて"
                     "いないとは扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-SYSTEM-SHELL-STARTUP-NEW",
        subject="system-shell-startup",
        summary=f"登録されていないシステム共通シェル起動"
                f"項目が{len(new)}件ある (追加・書き換え)",
        proposal="自分で足した・直した項目なら orina init で"
                 "登録し直す。覚えがなければ、次にログイン・"
                 "シェル起動する前に該当行を控えて承認後に"
                 "取り除く",
        rollback="控えた行を戻せば元に戻る",
        count=len(new))]


def check_ca_trust(baseline_path: str, root_dir=None) -> list:
    """ローカルCA信頼アンカーが登録済みだけかを見る。

    init は管理者が足すCA置き場と選択設定のハッシュを
    baseline へ登録する (0件でも登録済みとして残す)。
    以後に証明書を足されると偽サイトの証明書まで信頼
    する足場になるため、巡回で読み直し未登録の項目の
    件数だけを boundary にする。名前・中身は所見へ
    残さない。登録が無い旧 baseline では沈黙し、減る分
    も沈黙する。読めない場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_ca_trust" not in baseline:
        return []
    known = set(baseline["known_ca_trust"])
    try:
        current = guardian.ca_trust_hashes(root_dir=root_dir)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-CA-TRUST-UNKNOWN",
            subject="ca-trust",
            summary="ローカルCA信頼アンカーを確認できず、"
                    "未登録の項目が無いとは言えない",
            proposal="ca-certificates 等の置き場と形を"
                     "確認する。読めない理由が分からない間は"
                     "増えていないとは扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-CA-TRUST-NEW",
        subject="ca-trust",
        summary=f"登録されていないローカルCA信頼アンカー"
                f"項目が{len(new)}件ある (追加・書き換え)",
        proposal="自分で足した・直した項目なら orina init で"
                 "登録し直す。覚えがなければ、証明書を"
                 "信頼し直す前に該当ファイルを控えて承認後に"
                 "取り除く",
        rollback="控えたファイルを戻せば元に戻る",
        count=len(new))]


def check_name_resolution(baseline_path: str,
                          root_dir=None) -> list:
    """名前解決設定が登録済みだけかを見る。

    init は /etc/hosts・resolv.conf・nsswitch.conf・
    systemd-resolved 設定の有効行のハッシュを baseline
    へ登録する (0件でも登録済みとして残す)。以後に
    行を足されたり書き換えられたりすると偽の接続先へ
    誘導されるため、巡回で読み直し未登録の項目の
    件数だけを boundary にする。名前・アドレスは
    所見へ残さない。登録が無い旧 baseline では沈黙し、
    減る分も沈黙する。読めない場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_name_resolution" not in baseline:
        return []
    known = set(baseline["known_name_resolution"])
    try:
        current = guardian.name_resolution_hashes(
            root_dir=root_dir)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-NAME-RESOLUTION-UNKNOWN",
            subject="name-resolution",
            summary="名前解決設定を確認できず、"
                    "未登録の項目が無いとは言えない",
            proposal="/etc/hosts・resolv.conf 等の形を"
                     "確認する。読めない理由が分からない間は"
                     "増えていないとは扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-NAME-RESOLUTION-NEW",
        subject="name-resolution",
        summary=f"登録されていない名前解決設定"
                f"項目が{len(new)}件ある (追加・書き換え)",
        proposal="自分で足した・直した項目なら orina init で"
                 "登録し直す。覚えがなければ、名前を引く前に"
                 "該当行を控えて承認後に取り除く",
        rollback="控えた行を戻せば元に戻る",
        count=len(new))]


def check_system_package_repos(baseline_path: str,
                               root_dir=None) -> list:
    """システムパッケージ取得先が登録済みだけかを見る。

    init は apt sources・dnf/yum・zypp・pacman・apk 等の
    有効行のハッシュを baseline へ登録する (0件でも
    登録済みとして残す)。以後に取得先を足されたり
    URI や信頼設定を書き換えられたりすると偽パッケージ
    が導入経路へ入るため、巡回で読み直し未登録の項目の
    件数だけを boundary にする。URI・資格情報は所見へ
    残さない。登録が無い旧 baseline では沈黙し、減る分
    も沈黙する。読めない場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_system_package_repos" not in baseline:
        return []
    known = set(baseline["known_system_package_repos"])
    try:
        current = guardian.system_package_repos_hashes(
            root_dir=root_dir)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-SYSTEM-PACKAGE-REPOS-UNKNOWN",
            subject="system-package-repos",
            summary="システムパッケージ取得先を確認できず、"
                    "未登録の項目が無いとは言えない",
            proposal="apt sources・.repo 等の形を確認する。"
                     "読めない理由が分からない間は増えて"
                     "いないとは扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-SYSTEM-PACKAGE-REPOS-NEW",
        subject="system-package-repos",
        summary=f"登録されていないシステムパッケージ"
                f"取得先項目が{len(new)}件ある "
                f"(追加・書き換え)",
        proposal="自分で足した・直した項目なら orina init で"
                 "登録し直す。覚えがなければ、更新を実行"
                 "する前に該当行を控えて承認後に取り除く",
        rollback="控えた行を戻せば元に戻る",
        count=len(new))]


def check_system_generators(baseline_path: str,
                            root_dir=None) -> list:
    """システム systemd generator が登録済みだけかを見る。

    init は /etc/systemd 等の system-generators と
    system-environment-generators の実行ファイルの
    ハッシュを baseline へ登録する (0件でも登録済み
    として残す)。以後に足されたり書き換えられたり
    すると、起動・daemon-reload 時に root で実行される
    ため、巡回で読み直し未登録の組の件数だけを
    boundary にする。名前・中身は所見へ残さない。
    登録が無い旧 baseline では沈黙し、減る分も沈黙
    する。読めない場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_system_generators" not in baseline:
        return []
    known = set(baseline["known_system_generators"])
    try:
        current = guardian.system_generators_hashes(
            root_dir=root_dir)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-SYSTEM-GENERATORS-UNKNOWN",
            subject="system-generators",
            summary="システム systemd generator を確認できず、"
                    "未登録の実行ファイルが無いとは言えない",
            proposal="/etc/systemd の system-generators 等の"
                     "置き場と形を確認する。読めない理由が"
                     "分からない間は増えていないとは扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-SYSTEM-GENERATORS-NEW",
        subject="system-generators",
        summary=f"登録されていないシステム systemd "
                f"generator が{len(new)}件ある (追加・書き換え)",
        proposal="自分で足した・直したものなら orina init で"
                 "登録し直す。覚えがなければ、再起動や "
                 "daemon-reload の前に該当ファイルを控えて"
                 "承認後に取り除く",
        rollback="控えたファイルを戻せば元に戻る",
        count=len(new))]


def check_polkit_rules(baseline_path: str,
                       root_dir=None) -> list:
    """polkit ルールが登録済みだけかを見る。

    init は /etc/polkit-1/rules.d 等の .rules と旧形式
    localauthority 配下の .pkla のハッシュを baseline へ
    登録する (0件でも登録済みとして残す)。以後に足され
    たり書き換えられたりすると、特権操作の認証が素通し
    になりうるため、巡回で読み直し未登録の組の件数だけ
    を boundary にする。名前・中身は所見へ残さない。
    登録が無い旧 baseline では沈黙し、減る分も沈黙する。
    読めない場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_polkit_rules" not in baseline:
        return []
    known = set(baseline["known_polkit_rules"])
    try:
        current = guardian.polkit_rules_hashes(
            root_dir=root_dir)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-POLKIT-RULES-UNKNOWN",
            subject="polkit-rules",
            summary="polkit ルールを確認できず、未登録の"
                    "ルールが無いとは言えない",
            proposal="/etc/polkit-1/rules.d 等の置き場と形を"
                     "確認する。読めない理由が分からない間は"
                     "増えていないとは扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-POLKIT-RULES-NEW",
        subject="polkit-rules",
        summary=f"登録されていない polkit ルールが"
                f"{len(new)}件ある (追加・書き換え)",
        proposal="自分で足した・直したものなら orina init で"
                 "登録し直す。覚えがなければ、特権操作を"
                 "行う前に該当ファイルを控えて承認後に"
                 "取り除く",
        rollback="控えたファイルを戻せば元に戻る",
        count=len(new))]


def check_network_hooks(baseline_path: str,
                        root_dir=None) -> list:
    """ネットワーク接続時フックが登録済みだけかを見る。

    init は NetworkManager dispatcher・ifupdown・
    dhclient・ppp のフックのハッシュを baseline へ登録
    する (0件でも登録済みとして残す)。以後に足されたり
    書き換えられたりすると、接続・切断のたびに root で
    実行されうるため、巡回で読み直し未登録の組の件数
    だけを boundary にする。名前・中身は所見へ残さない。
    登録が無い旧 baseline では沈黙し、減る分も沈黙する。
    読めない場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_network_hooks" not in baseline:
        return []
    known = set(baseline["known_network_hooks"])
    try:
        current = guardian.network_hooks_hashes(
            root_dir=root_dir)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-NETWORK-HOOKS-UNKNOWN",
            subject="network-hooks",
            summary="ネットワーク接続時フックを確認できず、"
                    "未登録のフックが無いとは言えない",
            proposal="/etc/NetworkManager/dispatcher.d 等の"
                     "置き場と形を確認する。読めない理由が"
                     "分からない間は増えていないとは扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-NETWORK-HOOKS-NEW",
        subject="network-hooks",
        summary=f"登録されていないネットワーク接続時"
                f"フックが{len(new)}件ある (追加・書き換え)",
        proposal="自分で足した・直したものなら orina init で"
                 "登録し直す。覚えがなければ、ネットワーク"
                 "を切り替える前に該当ファイルを控えて"
                 "承認後に取り除く",
        rollback="控えたファイルを戻せば元に戻る",
        count=len(new))]


def check_logrotate_config(baseline_path: str,
                           root_dir=None) -> list:
    """logrotate 設定が登録済みだけかを見る。

    init は /etc/logrotate.conf・logrotate.d/* の有効行の
    ハッシュを baseline へ登録する (0件でも登録済みとして
    残す)。以後に postrotate 等のスクリプトを足されたり
    書き換えられたりすると、ローテーション時に root で
    実行されうるため、巡回で読み直し未登録の組の件数
    だけを boundary にする。名前・中身は所見へ残さない。
    登録が無い旧 baseline では沈黙し、減る分も沈黙する。
    読めない場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_logrotate_config" not in baseline:
        return []
    known = set(baseline["known_logrotate_config"])
    try:
        current = guardian.logrotate_config_hashes(
            root_dir=root_dir)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-LOGROTATE-CONFIG-UNKNOWN",
            subject="logrotate-config",
            summary="logrotate 設定を確認できず、未登録の"
                    "スクリプトが無いとは言えない",
            proposal="/etc/logrotate.conf・logrotate.d 等の"
                     "置き場と形を確認する。読めない理由が"
                     "分からない間は増えていないとは扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-LOGROTATE-CONFIG-NEW",
        subject="logrotate-config",
        summary=f"登録されていない logrotate 設定が"
                f"{len(new)}件ある (追加・書き換え)",
        proposal="自分で足した・直したものなら orina init で"
                 "登録し直す。覚えがなければ、次回"
                 "ローテーションの前に該当ファイルを控えて"
                 "承認後に取り除く",
        rollback="控えたファイルを戻せば元に戻る",
        count=len(new))]


def check_sysctl_config(baseline_path: str,
                        root_dir=None) -> list:
    """sysctl 設定が登録済みだけかを見る。

    init は /etc/sysctl.conf・sysctl.d/*.conf の有効行の
    ハッシュを baseline へ登録する (0件でも登録済みとして
    残す)。以後に kernel.core_pattern 等の行を足されたり
    書き換えられたりすると、クラッシュ時・起動時に root
    実行の足場になりうるため、巡回で読み直し未登録の組の
    件数だけを boundary にする。名前・中身は所見へ
    残さない。登録が無い旧 baseline では沈黙し、減る分も
    沈黙する。読めない場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_sysctl_config" not in baseline:
        return []
    known = set(baseline["known_sysctl_config"])
    try:
        current = guardian.sysctl_config_hashes(
            root_dir=root_dir)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-SYSCTL-CONFIG-UNKNOWN",
            subject="sysctl-config",
            summary="sysctl 設定を確認できず、未登録の"
                    "設定が無いとは言えない",
            proposal="/etc/sysctl.conf・sysctl.d 等の"
                     "置き場と形を確認する。読めない理由が"
                     "分からない間は増えていないとは扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-SYSCTL-CONFIG-NEW",
        subject="sysctl-config",
        summary=f"登録されていない sysctl 設定が"
                f"{len(new)}件ある (追加・書き換え)",
        proposal="自分で足した・直したものなら orina init で"
                 "登録し直す。覚えがなければ、再起動や "
                 "sysctl --system の前に該当ファイルを"
                 "控えて承認後に取り除く",
        rollback="控えたファイルを戻せば元に戻る",
        count=len(new))]


def check_sysv_init(baseline_path: str, root_dir=None) -> list:
    """SysV init スクリプトが登録済みだけかを見る。

    init は /etc/init.d・rc*.d・rc.local のハッシュを
    baseline へ登録する (0件でも登録済みとして残す)。
    以後にスクリプトや S/K リンクを足されたり書き換え
    られたりすると起動時に root で実行されうるため、
    巡回で読み直し未登録の組の件数だけを boundary に
    する。名前・中身は所見へ残さない。登録が無い旧
    baseline では沈黙し、減る分も沈黙する。読めない
    場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_sysv_init" not in baseline:
        return []
    known = set(baseline["known_sysv_init"])
    try:
        current = guardian.sysv_init_hashes(root_dir=root_dir)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-SYSV-INIT-UNKNOWN",
            subject="sysv-init",
            summary="SysV init スクリプトを確認できず、"
                    "未登録のスクリプトが無いとは言えない",
            proposal="/etc/init.d・rc*.d・rc.local 等の"
                     "置き場と形を確認する。読めない理由が"
                     "分からない間は増えていないとは扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-SYSV-INIT-NEW",
        subject="sysv-init",
        summary=f"登録されていない SysV init スクリプトが"
                f"{len(new)}件ある (追加・書き換え)",
        proposal="自分で足した・直したものなら orina init で"
                 "登録し直す。覚えがなければ、再起動の前に"
                 "該当ファイルを控えて承認後に取り除く",
        rollback="控えたファイルを戻せば元に戻る",
        count=len(new))]


def check_tmpfiles_sysusers(baseline_path: str,
                            root_dir=None) -> list:
    """tmpfiles/sysusers 設定が登録済みだけかを見る。

    init は tmpfiles.d・sysusers.d の有効行のハッシュを
    baseline へ登録する (0件でも登録済みとして残す)。
    以後に行を足されたり書き換えられたりすると、起動時に
    root でファイル作成・権限調整やアカウント作成・
    グループ所属追加が行われうるため、巡回で読み直し
    未登録の組の件数だけを boundary にする。名前・中身は
    所見へ残さない。登録が無い旧 baseline では沈黙し、
    減る分も沈黙する。読めない場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_tmpfiles_sysusers" not in baseline:
        return []
    known = set(baseline["known_tmpfiles_sysusers"])
    try:
        current = guardian.tmpfiles_sysusers_hashes(
            root_dir=root_dir)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-TMPFILES-SYSUSERS-UNKNOWN",
            subject="tmpfiles-sysusers",
            summary="tmpfiles/sysusers 設定を確認できず、"
                    "未登録の設定が無いとは言えない",
            proposal="tmpfiles.d・sysusers.d 等の置き場と形を"
                     "確認する。読めない理由が分からない間は"
                     "増えていないとは扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-TMPFILES-SYSUSERS-NEW",
        subject="tmpfiles-sysusers",
        summary=f"登録されていない tmpfiles/sysusers 設定が"
                f"{len(new)}件ある (追加・書き換え)",
        proposal="自分で足した・直したものなら orina init で"
                 "登録し直す。覚えがなければ、再起動や "
                 "systemd-tmpfiles / systemd-sysusers の実行"
                 "前に該当ファイルを控えて承認後に取り除く",
        rollback="控えたファイルを戻せば元に戻る",
        count=len(new))]


def check_boot_hooks(baseline_path: str, root_dir=None) -> list:
    """起動イメージ生成フックが登録済みだけかを見る。

    init は initramfs-tools・dracut・kernel-install の
    フックと設定のハッシュを baseline へ登録する (0件でも
    登録済みとして残す)。以後にスクリプトや設定行を足さ
    れたり書き換えられたりすると、カーネル更新・再生成時に
    root で実行され初期 RAM ディスクへ入り込みうるため、
    巡回で読み直し未登録の組の件数だけを boundary にする。
    名前・中身は所見へ残さない。登録が無い旧 baseline では
    沈黙し、減る分も沈黙する。読めない場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_boot_hooks" not in baseline:
        return []
    known = set(baseline["known_boot_hooks"])
    try:
        current = guardian.boot_hooks_hashes(root_dir=root_dir)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-BOOT-HOOKS-UNKNOWN",
            subject="boot-hooks",
            summary="起動イメージ生成フックを確認できず、"
                    "未登録のフックが無いとは言えない",
            proposal="initramfs-tools・dracut・kernel-install "
                     "等の置き場と形を確認する。読めない理由が"
                     "分からない間は増えていないとは扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-BOOT-HOOKS-NEW",
        subject="boot-hooks",
        summary=f"登録されていない起動イメージ生成フックが"
                f"{len(new)}件ある (追加・書き換え)",
        proposal="自分で足した・直したものなら orina init で"
                 "登録し直す。覚えがなければ、カーネル更新や"
                 "起動イメージ再生成の前に該当ファイルを控えて"
                 "承認後に取り除く",
        rollback="控えたファイルを戻せば元に戻る",
        count=len(new))]



def check_boot_loader(baseline_path: str, root_dir=None) -> list:
    """ブートローダー設定が登録済みだけかを見る。

    init は grub.d スクリプト・/etc/default/grub・custom.cfg・
    systemd-boot / rEFInd 設定とエントリ・カーネルコマンド
    ラインのハッシュを baseline へ登録する (0件でも登録済み
    として残す)。以後にスクリプトや設定行を足されたり書き
    換えられたりすると、grub-mkconfig 時に root で実行され
    たり次回起動のカーネル・起動引数を差し替えられたりし
    うるため、巡回で読み直し未登録の組の件数だけを boundary
    にする。名前・中身は所見へ残さない。登録が無い旧
    baseline では沈黙し、減る分も沈黙する。読めない場合は
    UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_boot_loader" not in baseline:
        return []
    known = set(baseline["known_boot_loader"])
    try:
        current = guardian.boot_loader_hashes(root_dir=root_dir)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-BOOT-LOADER-UNKNOWN",
            subject="boot-loader",
            summary="ブートローダー設定を確認できず、"
                    "未登録の設定が無いとは言えない",
            proposal="grub.d・/etc/default/grub・loader "
                     "エントリ等の置き場と形を確認する。"
                     "読めない理由が分からない間は増えて"
                     "いないとは扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-BOOT-LOADER-NEW",
        subject="boot-loader",
        summary=f"登録されていないブートローダー設定が"
                f"{len(new)}件ある (追加・書き換え)",
        proposal="自分で足した・直したものやカーネル更新で"
                 "増えたエントリなら orina init で登録し直す。"
                 "覚えがなければ、grub-mkconfig や再起動の前に"
                 "該当ファイルを控えて承認後に取り除く",
        rollback="控えたファイルを戻せば元に戻る",
        count=len(new))]


def check_motd_scripts(baseline_path: str, root_dir=None) -> list:
    """MOTD スクリプトが登録済みだけかを見る。

    init は /etc/update-motd.d の実行可能スクリプトの
    ハッシュを baseline へ登録する (0件でも登録済みとして
    残す)。以後にスクリプトを足されたり書き換えられたり
    すると、ログイン時に pam_motd が root で実行しうる
    ため、巡回で読み直し未登録の組の件数だけを boundary
    にする。名前・中身は所見へ残さない。登録が無い旧
    baseline では沈黙し、減る分も沈黙する。読めない場合は
    UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_motd_scripts" not in baseline:
        return []
    known = set(baseline["known_motd_scripts"])
    try:
        current = guardian.motd_scripts_hashes(root_dir=root_dir)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-MOTD-SCRIPTS-UNKNOWN",
            subject="motd-scripts",
            summary="MOTD スクリプトを確認できず、"
                    "未登録のスクリプトが無いとは言えない",
            proposal="/etc/update-motd.d の置き場と形を"
                     "確認する。読めない理由が分からない間は"
                     "増えていないとは扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-MOTD-SCRIPTS-NEW",
        subject="motd-scripts",
        summary=f"登録されていない MOTD スクリプトが"
                f"{len(new)}件ある (追加・書き換え)",
        proposal="自分で足した・直したものやパッケージ更新で"
                 "増えたものなら orina init で登録し直す。"
                 "覚えがなければ、次のログインの前に該当"
                 "ファイルを控えて承認後に取り除く",
        rollback="控えたファイルを戻せば元に戻る",
        count=len(new))]


def check_binfmt_config(baseline_path: str, root_dir=None) -> list:
    """binfmt 設定が登録済みだけかを見る。

    init は binfmt.d/*.conf の有効行のハッシュを baseline
    へ登録する (0件でも登録済みとして残す)。以後に
    インタプリタ登録行を足されたり書き換えられたりする
    と、一致するバイナリ形式の実行時に指定インタプリタが
    起動しうるため、巡回で読み直し未登録の組の件数だけを
    boundary にする。名前・中身は所見へ残さない。登録が
    無い旧 baseline では沈黙し、減る分も沈黙する。読め
    ない場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_binfmt_config" not in baseline:
        return []
    known = set(baseline["known_binfmt_config"])
    try:
        current = guardian.binfmt_config_hashes(
            root_dir=root_dir)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-BINFMT-CONFIG-UNKNOWN",
            subject="binfmt-config",
            summary="binfmt 設定を確認できず、"
                    "未登録の設定が無いとは言えない",
            proposal="binfmt.d の置き場と形を確認する。"
                     "読めない理由が分からない間は"
                     "増えていないとは扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-BINFMT-CONFIG-NEW",
        subject="binfmt-config",
        summary=f"登録されていない binfmt 設定が"
                f"{len(new)}件ある (追加・書き換え)",
        proposal="自分で足した・直したものやパッケージ更新で"
                 "増えたものなら orina init で登録し直す。"
                 "覚えがなければ、再起動や systemd-binfmt "
                 "再実行の前に該当ファイルを控えて承認後に"
                 "取り除く",
        rollback="控えたファイルを戻せば元に戻る",
        count=len(new))]



def check_scheduled_jobs(baseline_path: str, root_dir=None) -> list:
    """at ジョブと incron テーブルが登録済みだけかを見る。

    init は at ジョブと incron 有効行のハッシュを
    baseline へ登録する (0件でも登録済みとして残す)。
    以後にジョブや行を足されたり書き換えられたりすると
    予約時刻・ファイルイベントで実行されうるため、巡回で
    読み直し未登録の組の件数だけを boundary にする。
    名前・中身は所見へ残さない。登録が無い旧 baseline
    では沈黙し、減る分も沈黙する。読めない場合は
    UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_scheduled_jobs" not in baseline:
        return []
    known = set(baseline["known_scheduled_jobs"])
    try:
        current = guardian.scheduled_jobs_hashes(
            root_dir=root_dir)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-SCHEDULED-JOBS-UNKNOWN",
            subject="scheduled-jobs",
            summary="at/incron を確認できず、"
                    "未登録のジョブが無いとは言えない",
            proposal="at/incron の置き場と形を確認する。"
                     "読めない理由が分からない間は"
                     "増えていないとは扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-SCHEDULED-JOBS-NEW",
        subject="scheduled-jobs",
        summary=f"登録されていない at/incron 項目が"
                f"{len(new)}件ある (追加・書き換え)",
        proposal="自分で予約した・直したものなら orina "
                 "init で登録し直す。覚えがなければ、"
                 "実行時刻やイベントの前に該当ファイルを"
                 "控えて承認後に取り除く",
        rollback="控えたファイルを戻せば元に戻る",
        count=len(new))]


def check_launchd_jobs(baseline_path: str, root_dir=None) -> list:
    """macOS launchd ジョブが登録済みだけかを見る。

    init は LaunchAgents/Daemons の plist ハッシュを
    baseline へ登録する (0件でも登録済みとして残す)。
    以後に plist を足されたり ProgramArguments を書き
    換えられたりするとログイン・起動で実行されうるため、
    巡回で読み直し未登録の組の件数だけを boundary に
    する。名前・中身は所見へ残さない。登録が無い旧
    baseline では沈黙し、減る分も沈黙する。読めない
    場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_launchd_jobs" not in baseline:
        return []
    known = set(baseline["known_launchd_jobs"])
    try:
        current = guardian.launchd_jobs_hashes(
            root_dir=root_dir)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-LAUNCHD-JOBS-UNKNOWN",
            subject="launchd-jobs",
            summary="launchd ジョブを確認できず、"
                    "未登録のジョブが無いとは言えない",
            proposal="LaunchAgents/Daemons の置き場と形を"
                     "確認する。読めない理由が分からない間は"
                     "増えていないとは扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-LAUNCHD-JOBS-NEW",
        subject="launchd-jobs",
        summary=f"登録されていない launchd ジョブが"
                f"{len(new)}件ある (追加・書き換え)",
        proposal="自分で入れた・直したものやアプリ更新で"
                 "増えたものなら orina init で登録し直す。"
                 "覚えがなければ、次回ログイン・再起動の前に"
                 "該当 plist を控えて承認後に取り除く",
        rollback="控えた plist を戻せば元に戻る",
        count=len(new))]


def check_audit_config(baseline_path: str, root_dir=None) -> list:
    """Linux 監査設定が登録済みだけかを見る。

    init は auditd・ルール・プラグインの有効行ハッシュを
    baseline へ登録する (0件でも登録済みとして残す)。
    以後に監査無効化・除外ルールを足されたり、audisp
    プラグインを足されて root 実行されたり、記録先を
    書き換えられたりしうるため、巡回で読み直し未登録の
    組の件数だけを boundary にする。名前・中身は所見へ
    残さない。登録が無い旧 baseline では沈黙し、減る分も
    沈黙する。読めない場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_audit_config" not in baseline:
        return []
    known = set(baseline["known_audit_config"])
    try:
        current = guardian.audit_config_hashes(
            root_dir=root_dir)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-AUDIT-CONFIG-UNKNOWN",
            subject="audit-config",
            summary="監査設定を確認できず、"
                    "未登録の項目が無いとは言えない",
            proposal="etc/audit・etc/audisp の置き場と形を"
                     "確認する。読めない理由が分からない間は"
                     "増えていないとは扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-AUDIT-CONFIG-NEW",
        subject="audit-config",
        summary=f"登録されていない監査設定項目が"
                f"{len(new)}件ある (追加・書き換え)",
        proposal="自分で入れた・直したものや更新で増えた"
                 "ものなら orina init で登録し直す。覚えが"
                 "なければ、監査が止まる前に該当設定を控えて"
                 "承認後に取り除く",
        rollback="控えた設定を戻せば元に戻る",
        count=len(new))]


def check_syslog_config(baseline_path: str, root_dir=None) -> list:
    """ログデーモン設定が登録済みだけかを見る。

    init は rsyslog・syslog-ng 等の有効行ハッシュを baseline
    へ登録する (0件でも登録済みとして残す)。以後に
    プログラム実行 (omprog・program() 等) やログ抑止・転送の
    行を足されうるため、巡回で読み直し未登録の組の件数だけを
    boundary にする。名前・中身は所見へ残さない。登録が無い
    旧 baseline では沈黙し、減る分も沈黙する。読めない場合は
    UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_syslog_config" not in baseline:
        return []
    known = set(baseline["known_syslog_config"])
    try:
        current = guardian.syslog_config_hashes(
            root_dir=root_dir)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-SYSLOG-CONFIG-UNKNOWN",
            subject="syslog-config",
            summary="ログデーモン設定を確認できず、"
                    "未登録の項目が無いとは言えない",
            proposal="etc/rsyslog.conf・etc/rsyslog.d・"
                     "etc/syslog-ng の置き場と形を確認する。"
                     "読めない理由が分からない間は"
                     "増えていないとは扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-SYSLOG-CONFIG-NEW",
        subject="syslog-config",
        summary=f"登録されていないログデーモン設定項目が"
                f"{len(new)}件ある (追加・書き換え)",
        proposal="自分で入れた・直したものや更新で増えた"
                 "ものなら orina init で登録し直す。覚えが"
                 "なければ、ログが消える前に該当設定を控えて"
                 "承認後に取り除く",
        rollback="控えた設定を戻せば元に戻る",
        count=len(new))]


def check_firewall_config(baseline_path: str, root_dir=None) -> list:
    """ファイアウォール設定が登録済みだけかを見る。

    init は nftables・iptables 保存ルール・ufw・firewalld の
    有効行ハッシュを baseline へ登録する (0件でも登録済み
    として残す)。以後に許可ルール追加や既定ポリシー緩和を
    されうるため、巡回で読み直し未登録の組の件数だけを
    boundary にする。名前・中身は所見へ残さない。登録が無い
    旧 baseline では沈黙し、減る分も沈黙する。読めない場合は
    UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_firewall_config" not in baseline:
        return []
    known = set(baseline["known_firewall_config"])
    try:
        current = guardian.firewall_config_hashes(
            root_dir=root_dir)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-FIREWALL-CONFIG-UNKNOWN",
            subject="firewall-config",
            summary="ファイアウォール設定を確認できず、"
                    "未登録の項目が無いとは言えない",
            proposal="etc/nftables.conf・etc/ufw・"
                     "etc/firewalld 等の置き場と形を確認する。"
                     "読めない理由が分からない間は"
                     "増えていないとは扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-FIREWALL-CONFIG-NEW",
        subject="firewall-config",
        summary=f"登録されていないファイアウォール設定項目が"
                f"{len(new)}件ある (追加・書き換え)",
        proposal="自分で入れた・直したものや更新で増えた"
                 "ものなら orina init で登録し直す。覚えが"
                 "なければ、外から届く範囲が広がる前に該当"
                 "設定を控えて承認後に取り除く",
        rollback="控えた設定を戻せば元に戻る",
        count=len(new))]


def check_vpn_config(baseline_path: str, root_dir=None) -> list:
    """VPN 設定が登録済みだけかを見る。

    init は WireGuard・OpenVPN・strongSwan の有効行ハッシュ
    (鍵・秘密の行を除く) を baseline へ登録する (0件でも
    登録済みとして残す)。以後に接続時フックの追加や接続先・
    経路の書き換えをされうるため、巡回で読み直し未登録の組の
    件数だけを boundary にする。名前・中身は所見へ残さない。
    登録が無い旧 baseline では沈黙し、減る分も沈黙する。
    読めない場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_vpn_config" not in baseline:
        return []
    known = set(baseline["known_vpn_config"])
    try:
        current = guardian.vpn_config_hashes(root_dir=root_dir)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-VPN-CONFIG-UNKNOWN",
            subject="vpn-config",
            summary="VPN 設定を確認できず、未登録の項目が"
                    "無いとは言えない",
            proposal="etc/wireguard・etc/openvpn・"
                     "etc/ipsec.conf 等の置き場と形を確認する。"
                     "読めない理由が分からない間は増えて"
                     "いないとは扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-VPN-CONFIG-NEW",
        subject="vpn-config",
        summary=f"登録されていない VPN 設定項目が"
                f"{len(new)}件ある (追加・書き換え)",
        proposal="自分で入れた・直したものや更新で増えた"
                 "ものなら orina init で登録し直す。覚えが"
                 "なければ、次回接続で実行・転送される前に"
                 "該当設定を控えて承認後に取り除く",
        rollback="控えた設定を戻せば元に戻る",
        count=len(new))]


def check_fail2ban_config(baseline_path: str,
                          root_dir=None) -> list:
    """fail2ban 設定が登録済みだけかを見る。

    init は jail・action・filter の有効行ハッシュ (秘密を
    含む行を除く) を baseline へ登録する (0件でも登録済み
    として残す)。以後に遮断時実行コマンドの追加や
    ignoreip 拡大・無効化・failregex 書き換えをされうる
    ため、巡回で読み直し未登録の組の件数だけを boundary
    にする。名前・中身は所見へ残さない。登録が無い旧
    baseline では沈黙し、減る分も沈黙する。読めない
    場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_fail2ban_config" not in baseline:
        return []
    known = set(baseline["known_fail2ban_config"])
    try:
        current = guardian.fail2ban_config_hashes(
            root_dir=root_dir)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-FAIL2BAN-CONFIG-UNKNOWN",
            subject="fail2ban-config",
            summary="fail2ban 設定を確認できず、未登録の"
                    "項目が無いとは言えない",
            proposal="etc/fail2ban の置き場と形を確認する。"
                     "読めない理由が分からない間は増えて"
                     "いないとは扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-FAIL2BAN-CONFIG-NEW",
        subject="fail2ban-config",
        summary=f"登録されていない fail2ban 設定項目が"
                f"{len(new)}件ある (追加・書き換え)",
        proposal="自分で入れた・直したものや更新で増えた"
                 "ものなら orina init で登録し直す。覚えが"
                 "なければ、次回遮断で実行される前に該当"
                 "設定を控えて承認後に取り除く",
        rollback="控えた設定を戻せば元に戻る",
        count=len(new))]


def check_cloud_init_config(baseline_path: str,
                            root_dir=None) -> list:
    """cloud-init 設定が登録済みだけかを見る。

    init は cloud.cfg・cloud.cfg.d の有効行ハッシュ
    (秘密を含む行と write_files の content 配下を除く) を
    baseline へ登録する (0件でも登録済みとして残す)。
    以後に起動時実行コマンドの追加や write_files・
    users・ssh_authorized_keys・ssh_pwauth の書き換えを
    されうるため、巡回で読み直し未登録の組の件数だけを
    boundary にする。名前・中身は所見へ残さない。登録が
    無い旧 baseline では沈黙し、減る分も沈黙する。
    読めない場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_cloud_init_config" not in baseline:
        return []
    known = set(baseline["known_cloud_init_config"])
    try:
        current = guardian.cloud_init_config_hashes(
            root_dir=root_dir)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-CLOUD-INIT-CONFIG-UNKNOWN",
            subject="cloud-init-config",
            summary="cloud-init 設定を確認できず、未登録の"
                    "項目が無いとは言えない",
            proposal="etc/cloud の置き場と形を確認する。"
                     "読めない理由が分からない間は増えて"
                     "いないとは扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-CLOUD-INIT-CONFIG-NEW",
        subject="cloud-init-config",
        summary=f"登録されていない cloud-init 設定項目が"
                f"{len(new)}件ある (追加・書き換え)",
        proposal="自分で入れた・直したものや更新で増えた"
                 "ものなら orina init で登録し直す。覚えが"
                 "なければ、次回起動で実行される前に該当"
                 "設定を控えて承認後に取り除く",
        rollback="控えた設定を戻せば元に戻る",
        count=len(new))]


def check_container_runtime_config(baseline_path: str,
                                   root_dir=None) -> list:
    """コンテナ実行基盤設定が登録済みだけかを見る。

    init は Docker・containerd・Podman 系設定の有効行
    ハッシュ (資格情報を含む行を除く) を baseline へ登録
    する (0件でも登録済みとして残す)。以後に認証なし
    TCP 公開・runtime/hooks の実行先・registry mirror・
    署名ポリシーの追加や書き換えをされうるため、巡回で
    読み直し未登録の組の件数だけを boundary にする。
    名前・中身は所見へ残さない。登録が無い旧 baseline
    では沈黙し、減る分も沈黙する。読めない場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_container_runtime_config" not in baseline:
        return []
    known = set(baseline["known_container_runtime_config"])
    try:
        current = guardian.container_runtime_config_hashes(
            root_dir=root_dir)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-CONTAINER-RUNTIME-CONFIG-UNKNOWN",
            subject="container-runtime-config",
            summary="コンテナ実行基盤設定を確認できず、"
                    "未登録の項目が無いとは言えない",
            proposal="etc/docker・etc/containerd・"
                     "etc/containers の置き場と形を確認する。"
                     "読めない理由が分からない間は増えて"
                     "いないとは扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-CONTAINER-RUNTIME-CONFIG-NEW",
        subject="container-runtime-config",
        summary=f"登録されていないコンテナ実行基盤設定"
                f"項目が{len(new)}件ある (追加・書き換え)",
        proposal="自分で入れた・直したものや更新で増えた"
                 "ものなら orina init で登録し直す。覚えが"
                 "なければ、次回コンテナ起動で使われる前に"
                 "該当設定を控えて承認後に取り除く",
        rollback="控えた設定を戻せば元に戻る",
        count=len(new))]



def check_mail_config(baseline_path: str,
                      root_dir=None) -> list:
    """メール転送・配送設定が登録済みだけかを見る。

    init は aliases・postfix・dovecot 設定の有効行
    ハッシュ (資格情報を含む行を除く) を baseline へ登録
    する (0件でも登録済みとして残す)。以後に aliases の
    コマンド実行・転送先、mailbox_command・pipe
    サービス、認証・プラグイン設定の追加や書き換えを
    されうるため、巡回で読み直し未登録の組の件数だけを
    boundary にする。名前・中身は所見へ残さない。登録が
    無い旧 baseline では沈黙し、減る分も沈黙する。
    読めない場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_mail_config" not in baseline:
        return []
    known = set(baseline["known_mail_config"])
    try:
        current = guardian.mail_config_hashes(
            root_dir=root_dir)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-MAIL-CONFIG-UNKNOWN",
            subject="mail-config",
            summary="メール転送・配送設定を確認できず、"
                    "未登録の項目が無いとは言えない",
            proposal="etc/aliases・etc/postfix・"
                     "etc/dovecot の置き場と形を確認する。"
                     "読めない理由が分からない間は増えて"
                     "いないとは扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-MAIL-CONFIG-NEW",
        subject="mail-config",
        summary=f"登録されていないメール転送・配送設定"
                f"項目が{len(new)}件ある (追加・書き換え)",
        proposal="自分で入れた・直したものや更新で増えた"
                 "ものなら orina init で登録し直す。覚えが"
                 "なければ、次回メール受信で実行・転送"
                 "される前に該当設定を控えて承認後に"
                 "取り除く",
        rollback="控えた設定を戻せば元に戻る",
        count=len(new))]


def check_web_server_config(baseline_path: str,
                            root_dir=None) -> list:
    """Webサーバー設定が登録済みだけかを見る。

    init は nginx・Apache・Caddy・lighttpd 設定の有効行
    ハッシュ (資格情報を含む行を除く) を baseline へ登録
    する (0件でも登録済みとして残す)。以後に配信先・
    proxy先・公開範囲・認証・実行モジュール・TLS証明書
    設定の追加や書き換えをされうるため、巡回で読み直し
    未登録の組の件数だけを boundary にする。名前・中身は
    所見へ残さない。登録が無い旧 baseline では沈黙し、
    減る分も沈黙する。読めない場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_web_server_config" not in baseline:
        return []
    known = set(baseline["known_web_server_config"])
    try:
        current = guardian.web_server_config_hashes(
            root_dir=root_dir)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-WEB-SERVER-CONFIG-UNKNOWN",
            subject="web-server-config",
            summary="Webサーバー設定を確認できず、"
                    "未登録の項目が無いとは言えない",
            proposal="etc/nginx・etc/apache2・etc/httpd・"
                     "etc/caddy・etc/lighttpd の置き場と"
                     "形を確認する。読めない理由が分から"
                     "ない間は増えていないとは扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-WEB-SERVER-CONFIG-NEW",
        subject="web-server-config",
        summary=f"登録されていないWebサーバー設定"
                f"項目が{len(new)}件ある (追加・書き換え)",
        proposal="自分で入れた・直したものや更新で増えた"
                 "ものなら orina init で登録し直す。覚えが"
                 "なければ、次回Webサーバー再読み込みで"
                 "使われる前に該当設定を控えて承認後に"
                 "取り除く",
        rollback="控えた設定を戻せば元に戻る",
        count=len(new))]


def check_database_config(baseline_path: str,
                          root_dir=None) -> list:
    """DBサーバー設定が登録済みだけかを見る。

    init は Redis・PostgreSQL・MySQL/MariaDB・MongoDB・
    Elasticsearch/OpenSearch・Cassandra 設定の有効行
    ハッシュ (資格情報を含む行を除く) を baseline へ登録
    する (0件でも登録済みとして残す)。以後に認証方式・
    公開範囲・実行モジュール・プラグイン設定の追加や
    書き換えをされうるため、巡回で読み直し未登録の組の
    件数だけを boundary にする。名前・中身は所見へ
    残さない。登録が無い旧 baseline では沈黙し、減る分も
    沈黙する。読めない場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_database_config" not in baseline:
        return []
    known = set(baseline["known_database_config"])
    try:
        current = guardian.database_config_hashes(
            root_dir=root_dir)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-DATABASE-CONFIG-UNKNOWN",
            subject="database-config",
            summary="DBサーバー設定を確認できず、"
                    "未登録の項目が無いとは言えない",
            proposal="etc/redis・etc/postgresql・etc/mysql・"
                     "etc/mongod.conf・etc/elasticsearch の"
                     "置き場と形を確認する。読めない理由が"
                     "分からない間は増えていないとは"
                     "扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-DATABASE-CONFIG-NEW",
        subject="database-config",
        summary=f"登録されていないDBサーバー設定"
                f"項目が{len(new)}件ある (追加・書き換え)",
        proposal="自分で入れた・直したものや更新で増えた"
                 "ものなら orina init で登録し直す。覚えが"
                 "なければ、次回DBサーバー再読み込みで"
                 "使われる前に該当設定を控えて承認後に"
                 "取り除く",
        rollback="控えた設定を戻せば元に戻る",
        count=len(new))]


def check_directory_service_config(baseline_path: str,
                          root_dir=None) -> list:
    """ディレクトリ認証設定が登録済みだけかを見る。

    init は SSSD・Kerberos・LDAP クライアント・
    nslcd・realmd 設定の有効行
    ハッシュ (資格情報を含む行を除く) を baseline へ登録
    する (0件でも登録済みとして残す)。以後に認証先・認証方式・TLS検証・キャッシュ設定の追加や
    書き換えをされうるため、巡回で読み直し未登録の組の
    件数だけを boundary にする。名前・中身は所見へ
    残さない。登録が無い旧 baseline では沈黙し、減る分も
    沈黙する。読めない場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_directory_service_config" not in baseline:
        return []
    known = set(baseline["known_directory_service_config"])
    try:
        current = guardian.directory_service_config_hashes(
            root_dir=root_dir)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-DIRECTORY-SERVICE-CONFIG-UNKNOWN",
            subject="directory-service-config",
            summary="ディレクトリ認証設定を確認できず、"
                    "未登録の項目が無いとは言えない",
            proposal="etc/sssd・etc/krb5.conf・"
                     "etc/ldap.conf・etc/nslcd.conf の"
                     "置き場と形を確認する。読めない理由が"
                     "分からない間は増えていないとは"
                     "扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-DIRECTORY-SERVICE-CONFIG-NEW",
        subject="directory-service-config",
        summary=f"登録されていないディレクトリ認証設定"
                f"項目が{len(new)}件ある (追加・書き換え)",
        proposal="自分で入れた・直したものや更新で増えた"
                 "ものなら orina init で登録し直す。覚えが"
                 "なければ、次回ディレクトリ認証再読み込みで"
                 "使われる前に該当設定を控えて承認後に"
                 "取り除く",
        rollback="控えた設定を戻せば元に戻る",
        count=len(new))]


def check_display_manager_config(baseline_path: str,
                          root_dir=None) -> list:
    """ディスプレイマネージャー設定が登録済みだけかを見る。

    init は GDM・SDDM・LightDM・greetd・ly・xdm 設定と
    GDM のログイン時スクリプトの有効行
    ハッシュ (資格情報を含む行を除く) を baseline へ登録
    する (0件でも登録済みとして残す)。以後に自動ログイン・セッション・ログイン時実行の追加や
    書き換えをされうるため、巡回で読み直し未登録の組の
    件数だけを boundary にする。名前・中身は所見へ
    残さない。登録が無い旧 baseline では沈黙し、減る分も
    沈黙する。読めない場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_display_manager_config" not in baseline:
        return []
    known = set(baseline["known_display_manager_config"])
    try:
        current = guardian.display_manager_config_hashes(
            root_dir=root_dir)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-DISPLAY-MANAGER-CONFIG-UNKNOWN",
            subject="display-manager-config",
            summary="ディスプレイマネージャー設定を確認できず、"
                    "未登録の項目が無いとは言えない",
            proposal="etc/gdm3・etc/sddm.conf・"
                     "etc/lightdm・etc/greetd の"
                     "置き場と形を確認する。読めない理由が"
                     "分からない間は増えていないとは"
                     "扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-DISPLAY-MANAGER-CONFIG-NEW",
        subject="display-manager-config",
        summary=f"登録されていないディスプレイマネージャー設定"
                f"項目が{len(new)}件ある (追加・書き換え)",
        proposal="自分で入れた・直したものや更新で増えた"
                 "ものなら orina init で登録し直す。覚えが"
                 "なければ、次回ログイン画面表示で"
                 "使われる前に該当設定を控えて承認後に"
                 "取り除く",
        rollback="控えた設定を戻せば元に戻る",
        count=len(new))]

def check_file_sharing_config(baseline_path: str,
                          root_dir=None) -> list:
    """ファイル共有設定が登録済みだけかを見る。

    init は NFS・Samba・vsftpd・ProFTPD・pure-ftpd・
    netatalk 設定の有効行ハッシュ (資格情報を含む行を
    除く) を baseline へ登録する (0件でも登録済みとして
    残す)。以後に公開範囲・匿名許可・共有時実行の追加や
    書き換えをされうるため、巡回で読み直し未登録の組の
    件数だけを boundary にする。名前・中身は所見へ
    残さない。登録が無い旧 baseline では沈黙し、減る分も
    沈黙する。読めない場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_file_sharing_config" not in baseline:
        return []
    known = set(baseline["known_file_sharing_config"])
    try:
        current = guardian.file_sharing_config_hashes(
            root_dir=root_dir)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-FILE-SHARING-CONFIG-UNKNOWN",
            subject="file-sharing-config",
            summary="ファイル共有設定を確認できず、"
                    "未登録の項目が無いとは言えない",
            proposal="etc/exports・etc/samba・"
                     "etc/vsftpd.conf・etc/proftpd の"
                     "置き場と形を確認する。読めない理由が"
                     "分からない間は増えていないとは"
                     "扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-FILE-SHARING-CONFIG-NEW",
        subject="file-sharing-config",
        summary=f"登録されていないファイル共有設定"
                f"項目が{len(new)}件ある (追加・書き換え)",
        proposal="自分で入れた・直したものや更新で増えた"
                 "ものなら orina init で登録し直す。覚えが"
                 "なければ、次回共有再読み込みで"
                 "使われる前に該当設定を控えて承認後に"
                 "取り除く",
        rollback="控えた設定を戻せば元に戻る",
        count=len(new))]

def check_proxy_config(baseline_path: str,
                          root_dir=None) -> list:
    """プロキシ設定が登録済みだけかを見る。

    init は Squid・HAProxy・Privoxy・tinyproxy・
    Dante・3proxy・Varnish・Traefik・Envoy 設定の
    有効行ハッシュ (資格情報を含む行を
    除く) を baseline へ登録する (0件でも登録済みとして
    残す)。以後に許可範囲・転送先・外部実行の追加や
    書き換えをされうるため、巡回で読み直し未登録の組の
    件数だけを boundary にする。名前・中身は所見へ
    残さない。登録が無い旧 baseline では沈黙し、減る分も
    沈黙する。読めない場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_proxy_config" not in baseline:
        return []
    known = set(baseline["known_proxy_config"])
    try:
        current = guardian.proxy_config_hashes(
            root_dir=root_dir)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-PROXY-CONFIG-UNKNOWN",
            subject="proxy-config",
            summary="プロキシ設定を確認できず、"
                    "未登録の項目が無いとは言えない",
            proposal="etc/squid・etc/haproxy・"
                     "etc/privoxy・etc/tinyproxy の"
                     "置き場と形を確認する。読めない理由が"
                     "分からない間は増えていないとは"
                     "扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-PROXY-CONFIG-NEW",
        subject="proxy-config",
        summary=f"登録されていないプロキシ設定"
                f"項目が{len(new)}件ある (追加・書き換え)",
        proposal="自分で入れた・直したものや更新で増えた"
                 "ものなら orina init で登録し直す。覚えが"
                 "なければ、次回プロキシ再読み込みで"
                 "使われる前に該当設定を控えて承認後に"
                 "取り除く",
        rollback="控えた設定を戻せば元に戻る",
        count=len(new))]

def check_dns_server_config(baseline_path: str,
                          root_dir=None) -> list:
    """DNSサーバー設定が登録済みだけかを見る。

    init は BIND・Unbound・dnsmasq・PowerDNS・
    Knot・CoreDNS 設定の
    有効行ハッシュ (資格情報を含む行を
    除く) を baseline へ登録する (0件でも登録済みとして
    残す)。以後に再帰・問い合わせ許可範囲・転送先・応答書き換えの追加や
    書き換えをされうるため、巡回で読み直し未登録の組の
    件数だけを boundary にする。名前・中身は所見へ
    残さない。登録が無い旧 baseline では沈黙し、減る分も
    沈黙する。読めない場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_dns_server_config" not in baseline:
        return []
    known = set(baseline["known_dns_server_config"])
    try:
        current = guardian.dns_server_config_hashes(
            root_dir=root_dir)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-DNS-SERVER-CONFIG-UNKNOWN",
            subject="dns-server-config",
            summary="DNSサーバー設定を確認できず、"
                    "未登録の項目が無いとは言えない",
            proposal="etc/bind・etc/unbound・"
                     "etc/dnsmasq・etc/powerdns の"
                     "置き場と形を確認する。読めない理由が"
                     "分からない間は増えていないとは"
                     "扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-DNS-SERVER-CONFIG-NEW",
        subject="dns-server-config",
        summary=f"登録されていないDNSサーバー設定"
                f"項目が{len(new)}件ある (追加・書き換え)",
        proposal="自分で入れた・直したものや更新で増えた"
                 "ものなら orina init で登録し直す。覚えが"
                 "なければ、次回DNSサーバー再読み込みで"
                 "使われる前に該当設定を控えて承認後に"
                 "取り除く",
        rollback="控えた設定を戻せば元に戻る",
        count=len(new))]

def check_dhcp_server_config(baseline_path: str,
                          root_dir=None) -> list:
    """DHCPサーバー設定が登録済みだけかを見る。

    init は ISC DHCP・Kea 設定の
    有効行ハッシュ (資格情報を含む行を
    除く) を baseline へ登録する (0件でも登録済みとして
    残す)。以後に配布範囲・ゲートウェイ/DNS配布先・PXE起動先・
    フック読み込みの追加や
    書き換えをされうるため、巡回で読み直し未登録の組の
    件数だけを boundary にする。名前・中身は所見へ
    残さない。登録が無い旧 baseline では沈黙し、減る分も
    沈黙する。読めない場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_dhcp_server_config" not in baseline:
        return []
    known = set(baseline["known_dhcp_server_config"])
    try:
        current = guardian.dhcp_server_config_hashes(
            root_dir=root_dir)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-DHCP-SERVER-CONFIG-UNKNOWN",
            subject="dhcp-server-config",
            summary="DHCPサーバー設定を確認できず、"
                    "未登録の項目が無いとは言えない",
            proposal="etc/dhcp・etc/kea の"
                     "置き場と形を確認する。読めない理由が"
                     "分からない間は増えていないとは"
                     "扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-DHCP-SERVER-CONFIG-NEW",
        subject="dhcp-server-config",
        summary=f"登録されていないDHCPサーバー設定"
                f"項目が{len(new)}件ある (追加・書き換え)",
        proposal="自分で入れた・直したものや更新で増えた"
                 "ものなら orina init で登録し直す。覚えが"
                 "なければ、次回DHCPサーバー再読み込みで"
                 "使われる前に該当設定を控えて承認後に"
                 "取り除く",
        rollback="控えた設定を戻せば元に戻る",
        count=len(new))]

def check_time_sync_config(baseline_path: str,
                          root_dir=None) -> list:
    """時刻同期設定が登録済みだけかを見る。

    init は chrony・NTP・systemd-timesyncd 設定の
    有効行ハッシュ (資格情報を含む行を
    除く) を baseline へ登録する (0件でも登録済みとして
    残す)。以後に時刻供給元・許可範囲・大きな時刻跳躍の
    許容の追加や
    書き換えをされうるため、巡回で読み直し未登録の組の
    件数だけを boundary にする。名前・中身は所見へ
    残さない。登録が無い旧 baseline では沈黙し、減る分も
    沈黙する。読めない場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_time_sync_config" not in baseline:
        return []
    known = set(baseline["known_time_sync_config"])
    try:
        current = guardian.time_sync_config_hashes(
            root_dir=root_dir)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-TIME-SYNC-CONFIG-UNKNOWN",
            subject="time-sync-config",
            summary="時刻同期設定を確認できず、"
                    "未登録の項目が無いとは言えない",
            proposal="etc/chrony・etc/ntp.conf・etc/systemd/timesyncd.conf の"
                     "置き場と形を確認する。読めない理由が"
                     "分からない間は増えていないとは"
                     "扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-TIME-SYNC-CONFIG-NEW",
        subject="time-sync-config",
        summary=f"登録されていない時刻同期設定"
                f"項目が{len(new)}件ある (追加・書き換え)",
        proposal="自分で入れた・直したものや更新で増えた"
                 "ものなら orina init で登録し直す。覚えが"
                 "なければ、次回時刻同期サービス再読み込みで"
                 "使われる前に該当設定を控えて承認後に"
                 "取り除く",
        rollback="控えた設定を戻せば元に戻る",
        count=len(new))]


def check_backup_config(baseline_path: str,
                          root_dir=None) -> list:
    """バックアップ設定が登録済みだけかを見る。

    init は borgmatic・rclone・rsnapshot 等のバックアップ設定の
    有効行ハッシュ (資格情報を含む行を
    除く) を baseline へ登録する (0件でも登録済みとして
    残す)。以後に保存先・対象範囲・実行フックの追加や
    書き換えをされうるため、巡回で読み直し未登録の組の
    件数だけを boundary にする。名前・中身は所見へ
    残さない。登録が無い旧 baseline では沈黙し、減る分も
    沈黙する。読めない場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_backup_config" not in baseline:
        return []
    known = set(baseline["known_backup_config"])
    try:
        current = guardian.backup_config_hashes(
            root_dir=root_dir)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-BACKUP-CONFIG-UNKNOWN",
            subject="backup-config",
            summary="バックアップ設定を確認できず、"
                    "未登録の項目が無いとは言えない",
            proposal="etc/borgmatic・etc/rclone.conf・etc/rsnapshot.conf の"
                     "置き場と形を確認する。読めない理由が"
                     "分からない間は増えていないとは"
                     "扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-BACKUP-CONFIG-NEW",
        subject="backup-config",
        summary=f"登録されていないバックアップ設定"
                f"項目が{len(new)}件ある (追加・書き換え)",
        proposal="自分で入れた・直したものや更新で増えた"
                 "ものなら orina init で登録し直す。覚えが"
                 "なければ、次回バックアップ実行で"
                 "使われる前に該当設定を控えて承認後に"
                 "取り除く",
        rollback="控えた設定を戻せば元に戻る",
        count=len(new))]



def check_monitoring_config(baseline_path: str,
                          root_dir=None) -> list:
    """監視設定が登録済みだけかを見る。

    init は snmpd・Zabbix・Telegraf 等の監視設定の
    有効行ハッシュ (資格情報を含む行を
    除く) を baseline へ登録する (0件でも登録済みとして
    残す)。以後に送信先・遠隔実行項目・取得範囲の追加や
    書き換えをされうるため、巡回で読み直し未登録の組の
    件数だけを boundary にする。名前・中身は所見へ
    残さない。登録が無い旧 baseline では沈黙し、減る分も
    沈黙する。読めない場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_monitoring_config" not in baseline:
        return []
    known = set(baseline["known_monitoring_config"])
    try:
        current = guardian.monitoring_config_hashes(
            root_dir=root_dir)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-MONITORING-CONFIG-UNKNOWN",
            subject="monitoring-config",
            summary="監視設定を確認できず、"
                    "未登録の項目が無いとは言えない",
            proposal="etc/snmp・etc/zabbix・etc/telegraf の"
                     "置き場と形を確認する。読めない理由が"
                     "分からない間は増えていないとは"
                     "扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-MONITORING-CONFIG-NEW",
        subject="monitoring-config",
        summary=f"登録されていない監視設定"
                f"項目が{len(new)}件ある (追加・書き換え)",
        proposal="自分で入れた・直したものや更新で増えた"
                 "ものなら orina init で登録し直す。覚えが"
                 "なければ、次回監視エージェント再起動で"
                 "使われる前に該当設定を控えて承認後に"
                 "取り除く",
        rollback="控えた設定を戻せば元に戻る",
        count=len(new))]

def check_message_broker_config(baseline_path: str,
                          root_dir=None) -> list:
    """メッセージ基盤設定が登録済みだけかを見る。

    init は Mosquitto・RabbitMQ・Kafka 等のメッセージ基盤設定の
    有効行ハッシュ (資格情報を含む行を
    除く) を baseline へ登録する (0件でも登録済みとして
    残す)。以後に匿名許可・待受・認証方式・プラグインの追加や
    書き換えをされうるため、巡回で読み直し未登録の組の
    件数だけを boundary にする。名前・中身は所見へ
    残さない。登録が無い旧 baseline では沈黙し、減る分も
    沈黙する。読めない場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_message_broker_config" not in baseline:
        return []
    known = set(baseline["known_message_broker_config"])
    try:
        current = guardian.message_broker_config_hashes(
            root_dir=root_dir)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-MESSAGE-BROKER-CONFIG-UNKNOWN",
            subject="message-broker-config",
            summary="メッセージ基盤設定を確認できず、"
                    "未登録の項目が無いとは言えない",
            proposal="etc/mosquitto・etc/rabbitmq・etc/kafka の"
                     "置き場と形を確認する。読めない理由が"
                     "分からない間は増えていないとは"
                     "扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-MESSAGE-BROKER-CONFIG-NEW",
        subject="message-broker-config",
        summary=f"登録されていないメッセージ基盤設定"
                f"項目が{len(new)}件ある (追加・書き換え)",
        proposal="自分で入れた・直したものや更新で増えた"
                 "ものなら orina init で登録し直す。覚えが"
                 "なければ、次回メッセージ基盤再起動で"
                 "使われる前に該当設定を控えて承認後に"
                 "取り除く",
        rollback="控えた設定を戻せば元に戻る",
        count=len(new))]


def check_ci_runner_config(baseline_path: str,
                          root_dir=None) -> list:
    """CIランナー設定が登録済みだけかを見る。

    init は GitLab Runner・Buildkite・CircleCI Runner 等のCIランナー設定の
    有効行ハッシュ (資格情報を含む行を
    除く) を baseline へ登録する (0件でも登録済みとして
    残す)。以後にexecutor・特権実行・接続先・フックの追加や
    書き換えをされうるため、巡回で読み直し未登録の組の
    件数だけを boundary にする。名前・中身は所見へ
    残さない。登録が無い旧 baseline では沈黙し、減る分も
    沈黙する。読めない場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_ci_runner_config" not in baseline:
        return []
    known = set(baseline["known_ci_runner_config"])
    try:
        current = guardian.ci_runner_config_hashes(
            root_dir=root_dir)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-CI-RUNNER-CONFIG-UNKNOWN",
            subject="ci-runner-config",
            summary="CIランナー設定を確認できず、"
                    "未登録の項目が無いとは言えない",
            proposal="etc/gitlab-runner・etc/buildkite-agent・etc/circleci-runner の"
                     "置き場と形を確認する。読めない理由が"
                     "分からない間は増えていないとは"
                     "扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-CI-RUNNER-CONFIG-NEW",
        subject="ci-runner-config",
        summary=f"登録されていないCIランナー設定"
                f"項目が{len(new)}件ある (追加・書き換え)",
        proposal="自分で入れた・直したものや更新で増えた"
                 "ものなら orina init で登録し直す。覚えが"
                 "なければ、次回CIランナー再起動で"
                 "使われる前に該当設定を控えて承認後に"
                 "取り除く",
        rollback="控えた設定を戻せば元に戻る",
        count=len(new))]




def check_mac_policy_config(baseline_path: str,
                            root_dir=None) -> list:
    """強制アクセス制御設定が登録済みだけかを見る。

    init は AppArmor・SELinux 設定の有効行ハッシュ
    (資格情報を含む行を除く) を baseline へ登録する
    (0件でも登録済みとして残す)。以後に SELinux の
    permissive/disabled 化、プロファイルの追加・緩和、
    disable/・force-complain/ リンクによる無効化を
    されうるため、巡回で読み直し未登録の組の件数だけを
    boundary にする。名前・中身は所見へ残さない。登録が
    無い旧 baseline では沈黙し、減る分も沈黙する。
    読めない場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_mac_policy_config" not in baseline:
        return []
    known = set(baseline["known_mac_policy_config"])
    try:
        current = guardian.mac_policy_config_hashes(
            root_dir=root_dir)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-MAC-POLICY-CONFIG-UNKNOWN",
            subject="mac-policy-config",
            summary="強制アクセス制御設定を確認できず、"
                    "未登録の項目が無いとは言えない",
            proposal="etc/apparmor.d・etc/selinux の"
                     "置き場と形を確認する。読めない理由が"
                     "分からない間は増えていないとは"
                     "扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-MAC-POLICY-CONFIG-NEW",
        subject="mac-policy-config",
        summary=f"登録されていない強制アクセス制御設定"
                f"項目が{len(new)}件ある (追加・書き換え)",
        proposal="自分で入れた・直したものや更新で増えた"
                 "ものなら orina init で登録し直す。覚えが"
                 "なければ、次回再起動・ポリシー再読込で"
                 "使われる前に該当設定を控えて承認後に"
                 "取り除く",
        rollback="控えた設定を戻せば元に戻る",
        count=len(new))]



def check_package_signing_keys(baseline_path: str,
                               root_dir=None) -> list:
    """パッケージ署名鍵が登録済みだけかを見る。

    init は apt・rpm・apk・pacman の署名鍵ハッシュを baseline
    へ登録する (0件でも登録済みとして残す)。以後に鍵を足されたり
    差し替えられたりすると、その鍵で署名したパッケージが次回
    更新で正規扱いになるため、巡回で読み直し未登録の組の件数
    だけを boundary にする。名前・中身は所見へ残さない。登録が
    無い旧 baseline では沈黙し、減る分も沈黙する。
    読めない場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_package_signing_keys" not in baseline:
        return []
    known = set(baseline["known_package_signing_keys"])
    try:
        current = guardian.package_signing_key_hashes(
            root_dir=root_dir)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-PACKAGE-SIGNING-KEYS-UNKNOWN",
            subject="package-signing-keys",
            summary="パッケージ署名鍵を確認できず、"
                    "未登録の項目が無いとは言えない",
            proposal="etc/apt/trusted.gpg.d・etc/apt/keyrings・"
                     "etc/pki/rpm-gpg の置き場と形を確認する。"
                     "読めない理由が分からない間は増えて"
                     "いないとは扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-PACKAGE-SIGNING-KEYS-NEW",
        subject="package-signing-keys",
        summary=f"登録されていないパッケージ署名鍵"
                f"項目が{len(new)}件ある (追加・差し替え)",
        proposal="自分で入れた鍵や更新で増えたものなら "
                 "orina init で登録し直す。覚えがなければ、"
                 "次回更新で使われる前に該当する鍵を控えて"
                 "承認後に取り除く",
        rollback="控えた鍵を戻せば元に戻る",
        count=len(new))]


def check_account_defaults(baseline_path: str,
                           root_dir=None) -> list:
    """アカウント作成時の既定値が登録済みだけかを見る。

    init は login.defs・useradd・adduser の有効行と
    etc/skel 配下のハッシュを baseline へ登録する (0件でも
    登録済みとして残す)。以後に既定を緩められたり、skel
    へ起動ファイル・authorized_keys を置かれたりすると、
    次に作るアカウントへ弱い既定や永続化が移るため、巡回で
    読み直し未登録の組の件数だけを boundary にする。名前・
    中身は所見へ残さない。登録が無い旧 baseline では沈黙
    し、減る分も沈黙する。読めない場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_account_defaults" not in baseline:
        return []
    known = set(baseline["known_account_defaults"])
    try:
        current = guardian.account_defaults_hashes(
            root_dir=root_dir)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-ACCOUNT-DEFAULTS-UNKNOWN",
            subject="account-defaults",
            summary="アカウント作成時の既定値を"
                    "確認できず、未登録の項目が"
                    "無いとは言えない",
            proposal="etc/login.defs・etc/skel の"
                     "置き場と形を確認する。読めない"
                     "理由が分からない間は増えて"
                     "いないとは扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-ACCOUNT-DEFAULTS-NEW",
        subject="account-defaults",
        summary=f"登録されていないアカウント作成時の"
                f"既定値項目が{len(new)}件ある "
                f"(追加・書き換え)",
        proposal="自分で入れた・直したものや更新で"
                 "増えたものなら orina init で登録"
                 "し直す。覚えがなければ、次に"
                 "アカウントを作る前に該当する既定値・"
                 "skel を控えて承認後に取り除く",
        rollback="控えた既定値・skel を戻せば元に戻る",
        count=len(new))]


def check_mount_config(baseline_path: str,
                       root_dir=None) -> list:
    """起動時マウント設定が登録済みだけかを見る。

    init は etc/fstab・etc/crypttab の有効行のハッシュを
    baseline へ登録する (0件でも登録済みとして残す)。
    以後に bind マウントや nosuid/noexec/nodev を外す行、
    crypttab の keyscript= を足されると次回起動から効く
    ため、巡回で読み直し未登録の組の件数だけを boundary
    にする。中身は所見へ残さない。登録が無い旧 baseline
    では沈黙し、減る分も沈黙する。読めない場合は
    UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_mount_config" not in baseline:
        return []
    known = set(baseline["known_mount_config"])
    try:
        current = guardian.mount_config_hashes(
            root_dir=root_dir)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-MOUNT-CONFIG-UNKNOWN",
            subject="mount-config",
            summary="起動時マウント設定を"
                    "確認できず、未登録の項目が"
                    "無いとは言えない",
            proposal="etc/fstab・etc/crypttab の"
                     "置き場と形を確認する。読めない"
                     "理由が分からない間は増えて"
                     "いないとは扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-MOUNT-CONFIG-NEW",
        subject="mount-config",
        summary=f"登録されていない起動時マウント"
                f"設定項目が{len(new)}件ある "
                f"(追加・書き換え)",
        proposal="自分で入れた・直したものや更新で"
                 "増えたものなら orina init で登録"
                 "し直す。覚えがなければ、次回起動の"
                 "前に該当する行を控えて承認後に"
                 "取り除く",
        rollback="控えた行を戻せば元に戻る",
        count=len(new))]


def check_openssl_config(baseline_path: str,
                         root_dir=None) -> list:
    """OpenSSL 設定が登録済みだけかを見る。

    init は openssl.cnf の有効行のハッシュを baseline へ
    登録する (0件でも登録済みとして残す)。以後に
    provider / engine の module= や .include を足される
    と OpenSSL を読み込む全プロセスへ任意の共有
    ライブラリが入るため、巡回で読み直し未登録の組の
    件数だけを boundary にする。中身は所見へ残さない。
    登録が無い旧 baseline では沈黙し、減る分も沈黙する。
    読めない場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_openssl_config" not in baseline:
        return []
    known = set(baseline["known_openssl_config"])
    try:
        current = guardian.openssl_config_hashes(
            root_dir=root_dir)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-OPENSSL-CONFIG-UNKNOWN",
            subject="openssl-config",
            summary="OpenSSL設定を確認できず、未登録の"
                    "項目が無いとは言えない",
            proposal="etc/ssl/openssl.cnf 等の置き場と"
                     "形を確認する。読めない理由が"
                     "分からない間は増えていないとは"
                     "扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-OPENSSL-CONFIG-NEW",
        subject="openssl-config",
        summary=f"登録されていないOpenSSL設定項目が"
                f"{len(new)}件ある (追加・書き換え)",
        proposal="自分で入れた・直したものや更新で"
                 "増えたものなら orina init で登録"
                 "し直す。覚えがなければ、該当する行を"
                 "控えて承認後に取り除く",
        rollback="控えた行を戻せば元に戻る",
        count=len(new))]


def check_gnupg_config(baseline_path: str, home: str = "",
                       root_dir=None) -> list:
    """GnuPG 設定が登録済みだけかを見る。

    init は ~/.gnupg・etc/gnupg の *.conf・trustlist.txt の
    有効行のハッシュを baseline へ登録する (0件でも登録済み
    として残す)。以後に pinentry-program 等の実行指定や
    trust-model・信頼アンカーを足されると、次に署名・復号・
    検証したときに実行・検証結果が変わるため、巡回で読み直し
    未登録の組の件数だけを boundary にする。中身は所見へ
    残さない。登録が無い旧 baseline では沈黙し、減る分も
    沈黙する。読めない場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_gnupg_config" not in baseline:
        return []
    known = set(baseline["known_gnupg_config"])
    try:
        current = guardian.gnupg_config_hashes(
            home=home, root_dir=root_dir)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-GNUPG-CONFIG-UNKNOWN",
            subject="gnupg-config",
            summary="GnuPG設定を確認できず、未登録の"
                    "項目が無いとは言えない",
            proposal="~/.gnupg・etc/gnupg の置き場と"
                     "形を確認する。読めない理由が"
                     "分からない間は増えていないとは"
                     "扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-GNUPG-CONFIG-NEW",
        subject="gnupg-config",
        summary=f"登録されていないGnuPG設定項目が"
                f"{len(new)}件ある (追加・書き換え)",
        proposal="自分で入れた・直したものや更新で"
                 "増えたものなら orina init で登録"
                 "し直す。覚えがなければ、次に署名・"
                 "復号する前に該当する行を控えて"
                 "承認後に取り除く",
        rollback="控えた行を戻せば元に戻る",
        count=len(new))]


def check_ssh_host_trust(baseline_path: str, home: str = "",
                         root_dir=None) -> list:
    """SSH ホスト信頼が登録済みだけかを見る。

    init は ~/.ssh/known_hosts・etc/ssh/ssh_known_hosts 等の
    有効行のハッシュを baseline へ登録する (0件でも登録済み
    として残す)。以後に @cert-authority 行やホスト鍵行を
    足されると、偽ホストを警告なしに信頼するため、巡回で
    読み直し未登録の組の件数だけを boundary にする。ホスト
    名・鍵は所見へ残さない。登録が無い旧 baseline では
    沈黙し、減る分も沈黙する。読めない場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_ssh_host_trust" not in baseline:
        return []
    known = set(baseline["known_ssh_host_trust"])
    try:
        current = guardian.ssh_host_trust_hashes(
            home=home, root_dir=root_dir)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-SSH-HOST-TRUST-UNKNOWN",
            subject="ssh-host-trust",
            summary="SSHホスト信頼を確認できず、未登録の"
                    "項目が無いとは言えない",
            proposal="~/.ssh/known_hosts・"
                     "etc/ssh/ssh_known_hosts の置き場と"
                     "形を確認する。読めない理由が"
                     "分からない間は増えていないとは"
                     "扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-SSH-HOST-TRUST-NEW",
        subject="ssh-host-trust",
        summary=f"登録されていないSSHホスト信頼項目が"
                f"{len(new)}件ある (追加・書き換え)",
        proposal="自分で接続して増えたものなら orina init "
                 "で登録し直す。覚えがなければ、次にSSH"
                 "接続する前に該当する行を控えて承認後に"
                 "取り除く",
        rollback="控えた行を戻せば元に戻る",
        count=len(new))]

def check_http_client_config(baseline_path: str, home: str = "",
                             root_dir=None) -> list:
    """HTTP クライアント設定が登録済みだけかを見る。

    init は ~/.curlrc・~/.wgetrc・etc/wgetrc 等の有効行の
    ハッシュを baseline へ登録する (0件でも登録済みとして
    残す)。以後に insecure・check_certificate = off・
    proxy 等を足されると全ての curl/wget の TLS 検証や
    経路が変わるため、巡回で読み直し未登録の組の件数だけを
    boundary にする。中身は所見へ残さない。登録が無い旧
    baseline では沈黙し、減る分も沈黙する。読めない場合は
    UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_http_client_config" not in baseline:
        return []
    known = set(baseline["known_http_client_config"])
    try:
        current = guardian.http_client_config_hashes(
            home=home, root_dir=root_dir)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-HTTP-CLIENT-CONFIG-UNKNOWN",
            subject="http-client-config",
            summary="HTTPクライアント設定を確認できず、"
                    "未登録の項目が無いとは言えない",
            proposal="~/.curlrc・~/.wgetrc・etc/wgetrc の"
                     "置き場と形を確認する。読めない理由が"
                     "分からない間は増えていないとは"
                     "扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-HTTP-CLIENT-CONFIG-NEW",
        subject="http-client-config",
        summary=f"登録されていないHTTPクライアント設定項目が"
                f"{len(new)}件ある (追加・書き換え)",
        proposal="自分で入れた・直したものなら orina init "
                 "で登録し直す。覚えがなければ、次に "
                 "curl/wget を使う前に該当する行を控えて"
                 "承認後に取り除く",
        rollback="控えた行を戻せば元に戻る",
        count=len(new))]


def check_browser_extensions(baseline_path: str,
                             home: str = "") -> list:
    """ブラウザ拡張機能が登録済みだけかを見る。

    init は Chromium系・Firefox の拡張機能 (置き場・ID・
    権限まわりの宣言) のハッシュを baseline へ登録する
    (0件でも登録済みとして残す)。以後に拡張機能を足されたり
    権限を広げられたりすると全ページの本文・入力・
    セッションへ触れるため、巡回で読み直し未登録の組の
    件数だけを boundary にする。名前・中身は所見へ残さない。
    登録が無い旧 baseline では沈黙し、減る分・同じ権限の
    ままの更新も沈黙する。読めない場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_browser_extensions" not in baseline:
        return []
    known = set(baseline["known_browser_extensions"])
    try:
        current = guardian.browser_extensions_hashes(home=home)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-BROWSER-EXTENSIONS-UNKNOWN",
            subject="browser-extensions",
            summary="ブラウザ拡張機能を確認できず、未登録の"
                    "項目が無いとは言えない",
            proposal="ブラウザのプロファイル配下の拡張機能の"
                     "置き場と形を確認する。読めない理由が"
                     "分からない間は増えていないとは"
                     "扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-BROWSER-EXTENSIONS-NEW",
        subject="browser-extensions",
        summary=f"登録されていないブラウザ拡張機能項目が"
                f"{len(new)}件ある (追加・権限拡大)",
        proposal="自分で入れた・権限を許したものなら "
                 "orina init で登録し直す。覚えがなければ、"
                 "次にブラウザで大事な操作をする前に該当する"
                 "拡張機能を控えて承認後に取り除く",
        rollback="控えた拡張機能を入れ直せば元に戻る",
        count=len(new))]



def check_ide_extensions(baseline_path: str,
                         home: str = "") -> list:
    """IDE拡張機能が登録済みだけかを見る。

    init は VS Code系・JetBrains系の拡張機能 (置き場・
    発行元と名前・起動条件・依存の宣言) のハッシュを
    baseline へ登録する (0件でも登録済みとして残す)。
    以後に拡張機能を足されたり起動条件を広げられたり
    するとエディタを開くたびに任意コードが動くため、
    巡回で読み直し未登録の組の件数だけを boundary に
    する。名前・中身は所見へ残さない。登録が無い旧
    baseline では沈黙し、減る分・同じ宣言のままの更新も
    沈黙する。読めない場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_ide_extensions" not in baseline:
        return []
    known = set(baseline["known_ide_extensions"])
    try:
        current = guardian.ide_extensions_hashes(home=home)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-IDE-EXTENSIONS-UNKNOWN",
            subject="ide-extensions",
            summary="IDE拡張機能を確認できず、未登録の"
                    "項目が無いとは言えない",
            proposal="IDEの拡張機能の置き場と形を確認する。"
                     "読めない理由が分からない間は"
                     "増えていないとは扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-IDE-EXTENSIONS-NEW",
        subject="ide-extensions",
        summary=f"登録されていないIDE拡張機能項目が"
                f"{len(new)}件ある (追加・起動条件拡大)",
        proposal="自分で入れた・起動条件を許したものなら "
                 "orina init で登録し直す。覚えがなければ、"
                 "次にIDEで大事な操作をする前に該当する"
                 "拡張機能を控えて承認後に取り除く",
        rollback="控えた拡張機能を入れ直せば元に戻る",
        count=len(new))]


def check_mcp_servers(baseline_path: str,
                      home: str = "") -> list:
    """MCPサーバー設定が登録済みだけかを見る。

    init は各AIツールの設定ファイルにあるサーバー表
    (置き場・サーバー名・実行/接続の宣言) のハッシュを
    baseline へ登録する (0件でも登録済みとして残す)。
    以後にサーバーを足されたりコマンドや接続先を
    書き換えられたりすると、AIツールを開くたびに
    任意コマンドが動くため、巡回で読み直し未登録の組の
    件数だけを boundary にする。名前・中身は所見へ
    残さない。登録が無い旧 baseline では沈黙し、減る分も
    沈黙する。読めない場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_mcp_servers" not in baseline:
        return []
    known = set(baseline["known_mcp_servers"])
    try:
        current = guardian.mcp_servers_hashes(home=home)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-MCP-SERVERS-UNKNOWN",
            subject="mcp-servers",
            summary="MCPサーバー設定を確認できず、未登録の"
                    "項目が無いとは言えない",
            proposal="AIツールの設定ファイルの置き場と形を"
                     "確認する。読めない理由が分からない間は"
                     "増えていないとは扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-MCP-SERVERS-NEW",
        subject="mcp-servers",
        summary=f"登録されていないMCPサーバー項目が"
                f"{len(new)}件ある (追加・書き換え)",
        proposal="自分で足した・書き換えたものなら "
                 "orina init で登録し直す。覚えがなければ、"
                 "次にAIツールで大事な操作をする前に該当する"
                 "サーバー設定を控えて承認後に取り除く",
        rollback="控えたサーバー設定を戻せば元に戻る",
        count=len(new))]


def check_agent_hooks(baseline_path: str,
                      home: str = "") -> list:
    """AIエージェントhooks設定が登録済みだけかを見る。

    init は各AIツールの設定ファイルにある hooks 表
    (置き場・出来事・matcher・コマンド) のハッシュを
    baseline へ登録する (0件でも登録済みとして残す)。
    以後にhooksを足されたりコマンドを書き換えられたり
    すると、AIツールを使うたびに任意コマンドが動くため、
    巡回で読み直し未登録の組の件数だけを boundary に
    する。名前・中身は所見へ残さない。登録が無い旧
    baseline では沈黙し、減る分も沈黙する。読めない
    場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_agent_hooks" not in baseline:
        return []
    known = set(baseline["known_agent_hooks"])
    try:
        current = guardian.agent_hooks_hashes(home=home)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-AGENT-HOOKS-UNKNOWN",
            subject="agent-hooks",
            summary="AIエージェントhooks設定を確認できず、"
                    "未登録の項目が無いとは言えない",
            proposal="AIツールの設定ファイルの置き場と形を"
                     "確認する。読めない理由が分からない間は"
                     "増えていないとは扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-AGENT-HOOKS-NEW",
        subject="agent-hooks",
        summary=f"登録されていないAIエージェントhooks項目が"
                f"{len(new)}件ある (追加・書き換え)",
        proposal="自分で足した・書き換えたものなら "
                 "orina init で登録し直す。覚えがなければ、"
                 "次にAIツールで大事な操作をする前に該当する"
                 "hooks設定を控えて承認後に取り除く",
        rollback="控えたhooks設定を戻せば元に戻る",
        count=len(new))]

def check_agent_permissions(baseline_path: str,
                            home: str = "") -> list:
    """AIエージェント権限設定が登録済みだけかを見る。

    init は各AIツールの設定ファイルにある権限キー
    (許可・拒否・承認モード・サンドボックス) の宣言
    全体のハッシュを baseline へ登録する (0件でも
    登録済みとして残す)。キーごとに全体を見るので、
    許可の追加だけでなく拒否の削除・緩和でも新しい組に
    なり boundary にする。値の中身は所見へ残さない。
    登録が無い旧 baseline では沈黙し、ファイル自体の
    削除も沈黙する。読めない場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_agent_permissions" not in baseline:
        return []
    known = set(baseline["known_agent_permissions"])
    try:
        current = guardian.agent_permissions_hashes(home=home)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-AGENT-PERMISSIONS-UNKNOWN",
            subject="agent-permissions",
            summary="AIエージェント権限設定を確認できず、"
                    "未登録の項目が無いとは言えない",
            proposal="AIツールの設定ファイルの置き場と形を"
                     "確認する。読めない理由が分からない間は"
                     "増えていないとは扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-AGENT-PERMISSIONS-NEW",
        subject="agent-permissions",
        summary=f"登録されていないAIエージェント権限項目が"
                f"{len(new)}件ある (追加・緩和)",
        proposal="自分で広げた・緩めたものなら "
                 "orina init で登録し直す。覚えがなければ、"
                 "次にAIツールで大事な操作をする前に該当する"
                 "権限設定を控えて承認後に戻す",
        rollback="控えた権限設定を戻せば元に戻る",
        count=len(new))]

def check_agent_instructions(baseline_path: str,
                             home: str = "") -> list:
    """AIエージェント指示・スキルが登録済みだけかを見る。

    init は常時読み込みの指示ファイルとスキル・
    コマンド・サブエージェント定義の置き場・中身の
    ハッシュを baseline へ登録する (0件でも登録済み
    として残す)。追加・書き換えは boundary。本文は
    所見へ残さない。登録が無い旧 baseline では沈黙し、
    ファイル自体の削除も沈黙する。読めない場合は
    UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_agent_instructions" not in baseline:
        return []
    known = set(baseline["known_agent_instructions"])
    try:
        current = guardian.agent_instructions_hashes(
            home=home)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-AGENT-INSTRUCTIONS-UNKNOWN",
            subject="agent-instructions",
            summary="AIエージェント指示・スキルを"
                    "確認できず、未登録の項目が無いとは"
                    "言えない",
            proposal="AIツールの指示・スキル置き場と形を"
                     "確認する。読めない理由が分からない"
                     "間は増えていないとは扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-AGENT-INSTRUCTIONS-NEW",
        subject="agent-instructions",
        summary=f"登録されていないAIエージェント指示・"
                f"スキル項目が{len(new)}件ある "
                f"(追加・書き換え)",
        proposal="自分で足した・書き換えたものなら "
                 "orina init で登録し直す。覚えがなければ、"
                 "次にAIツールで大事な操作をする前に該当"
                 "する指示・スキルを控えて承認後に戻す",
        rollback="控えた指示・スキルを戻せば元に戻る",
        count=len(new))]


def check_dev_autoexec(baseline_path: str,
                       home: str = "") -> list:
    """開発ツール自動実行設定が登録済みだけかを見る。

    init は direnv・mise・ユーザータスク・git テンプレート
    hooks の置き場・中身のハッシュを baseline へ登録する
    (0件でも登録済みとして残す)。追加・書き換えは
    boundary。本文は所見へ残さない。登録が無い旧
    baseline では沈黙し、ファイル自体の削除も沈黙する。
    読めない場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_dev_autoexec" not in baseline:
        return []
    known = set(baseline["known_dev_autoexec"])
    try:
        current = guardian.dev_autoexec_hashes(home=home)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-DEV-AUTOEXEC-UNKNOWN",
            subject="dev-autoexec",
            summary="開発ツール自動実行設定を確認できず、"
                    "未登録の項目が無いとは言えない",
            proposal="direnv・mise・ユーザータスク・git "
                     "テンプレート hooks の置き場と形を"
                     "確認する。読めない理由が分からない"
                     "間は増えていないとは扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-DEV-AUTOEXEC-NEW",
        subject="dev-autoexec",
        summary=f"登録されていない開発ツール自動実行項目が"
                f"{len(new)}件ある (追加・書き換え)",
        proposal="自分で足した・書き換えたものなら "
                 "orina init で登録し直す。覚えがなければ、"
                 "次にプロジェクトを開く・ディレクトリへ"
                 "入る前に該当する設定を控えて承認後に戻す",
        rollback="控えた設定を戻せば元に戻る",
        count=len(new))]

def check_kubeconfig_trust(baseline_path: str,
                           home: str = "") -> list:
    """kubeconfig 接続先が登録済みだけかを見る。

    init は ~/.kube/config の server・proxy-url・CA・
    tls-server-name・insecure-skip-tls-verify: true の
    ハッシュを baseline へ登録する (0件でも登録済みとして
    残す)。追加・書き換えは boundary。値そのものは所見へ
    残さない。登録が無い旧 baseline では沈黙し、項目の
    削除も沈黙する。読めない場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_kubeconfig_trust" not in baseline:
        return []
    known = set(baseline["known_kubeconfig_trust"])
    try:
        current = guardian.kubeconfig_trust_hashes(home=home)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-KUBECONFIG-TRUST-UNKNOWN",
            subject="kubeconfig-trust",
            summary="kubeconfig の接続先を確認できず、"
                    "未登録の項目が無いとは言えない",
            proposal="~/.kube/config の置き場と形を確認する。"
                     "読めない理由が分からない間は増えて"
                     "いないとは扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-KUBECONFIG-TRUST-NEW",
        subject="kubeconfig-trust",
        summary=f"登録されていない kubeconfig 接続先項目が"
                f"{len(new)}件ある (追加・書き換え)",
        proposal="自分で足した・書き換えたものなら "
                 "orina init で登録し直す。覚えがなければ、"
                 "次に kubectl を使う前に該当する接続先を"
                 "控えて承認後に戻す",
        rollback="控えた接続先を戻せば元に戻る",
        count=len(new))]


def check_helm_repos(baseline_path: str,
                     home: str = "") -> list:
    """Helm リポジトリが登録済みだけかを見る。

    init は repositories.yaml の url・caFile・certFile・
    keyFile・insecure_skip_tls_verify: true・
    pass_credentials_all: true のハッシュを baseline へ
    登録する (0件でも登録済みとして残す)。追加・書き換えは
    boundary。値そのものは所見へ残さない。登録が無い旧
    baseline では沈黙し、項目の削除も沈黙する。読めない
    場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_helm_repos" not in baseline:
        return []
    known = set(baseline["known_helm_repos"])
    try:
        current = guardian.helm_repos_hashes(home=home)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-HELM-REPOS-UNKNOWN",
            subject="helm-repos",
            summary="Helm リポジトリを確認できず、"
                    "未登録の項目が無いとは言えない",
            proposal="repositories.yaml の置き場と形を"
                     "確認する。読めない理由が分からない"
                     "間は増えていないとは扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-HELM-REPOS-NEW",
        subject="helm-repos",
        summary=f"登録されていない Helm リポジトリ項目が"
                f"{len(new)}件ある (追加・書き換え)",
        proposal="自分で足した・書き換えたものなら "
                 "orina init で登録し直す。覚えがなければ、"
                 "次に helm を使う前に該当する取得先を"
                 "控えて承認後に戻す",
        rollback="控えた取得先を戻せば元に戻る",
        count=len(new))]


def check_terraform_config(baseline_path: str,
                           home: str = "") -> list:
    """Terraform CLI 設定が登録済みだけかを見る。

    init は ~/.terraformrc の provider ミラー・
    dev_overrides・plugin_cache_dir・credentials の宛先・
    credentials_helper のハッシュを baseline へ登録する
    (0件でも登録済みとして残す)。追加・書き換えは
    boundary。値そのものは所見へ残さない。登録が無い旧
    baseline では沈黙し、項目の削除も沈黙する。読めない
    場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_terraform_config" not in baseline:
        return []
    known = set(baseline["known_terraform_config"])
    try:
        current = guardian.terraform_config_hashes(home=home)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-TERRAFORM-CONFIG-UNKNOWN",
            subject="terraform-config",
            summary="Terraform CLI 設定を確認できず、"
                    "未登録の項目が無いとは言えない",
            proposal="~/.terraformrc の置き場と形を"
                     "確認する。読めない理由が分からない"
                     "間は増えていないとは扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-TERRAFORM-CONFIG-NEW",
        subject="terraform-config",
        summary=f"登録されていない Terraform CLI 設定項目が"
                f"{len(new)}件ある (追加・書き換え)",
        proposal="自分で足した・書き換えたものなら "
                 "orina init で登録し直す。覚えがなければ、"
                 "次に terraform を使う前に該当する取得先を"
                 "控えて承認後に戻す",
        rollback="控えた取得先を戻せば元に戻る",
        count=len(new))]


def check_ansible_config(baseline_path: str,
                         home: str = "") -> list:
    """Ansible 設定が登録済みだけかを見る。

    init は ~/.ansible.cfg の実行コード置き場・
    vault_password_file・inventory・鍵・Galaxy
    サーバー・host_key_checking 無効化のハッシュを
    baseline へ登録する (0件でも登録済みとして
    残す)。追加・書き換えは boundary。値そのものは
    所見へ残さない。登録が無い旧 baseline では
    沈黙し、項目の削除も沈黙する。読めない場合は
    UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_ansible_config" not in baseline:
        return []
    known = set(baseline["known_ansible_config"])
    try:
        current = guardian.ansible_config_hashes(home=home)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-ANSIBLE-CONFIG-UNKNOWN",
            subject="ansible-config",
            summary="Ansible 設定を確認できず、"
                    "未登録の項目が無いとは言えない",
            proposal="~/.ansible.cfg の置き場と形を"
                     "確認する。読めない理由が分からない"
                     "間は増えていないとは扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-ANSIBLE-CONFIG-NEW",
        subject="ansible-config",
        summary=f"登録されていない Ansible 設定項目が"
                f"{len(new)}件ある (追加・書き換え)",
        proposal="自分で足した・書き換えたものなら "
                 "orina init で登録し直す。覚えがなければ、"
                 "次に ansible を使う前に該当する置き場を"
                 "控えて承認後に戻す",
        rollback="控えた置き場を戻せば元に戻る",
        count=len(new))]


def check_vagrant_config(baseline_path: str,
                         home: str = "") -> list:
    """Vagrant 設定が登録済みだけかを見る。

    init は ~/.vagrant.d/Vagrantfile の行と
    plugins.json のプラグイン項目のハッシュを
    baseline へ登録する (0件でも登録済みとして
    残す)。追加・書き換えは boundary。値そのものは
    所見へ残さない。登録が無い旧 baseline では
    沈黙し、項目の削除も沈黙する。読めない場合は
    UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_vagrant_config" not in baseline:
        return []
    known = set(baseline["known_vagrant_config"])
    try:
        current = guardian.vagrant_config_hashes(home=home)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-VAGRANT-CONFIG-UNKNOWN",
            subject="vagrant-config",
            summary="Vagrant 設定を確認できず、"
                    "未登録の項目が無いとは言えない",
            proposal="~/.vagrant.d の置き場と形を"
                     "確認する。読めない理由が分からない"
                     "間は増えていないとは扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-VAGRANT-CONFIG-NEW",
        subject="vagrant-config",
        summary=f"登録されていない Vagrant 設定項目が"
                f"{len(new)}件ある (追加・書き換え)",
        proposal="自分で足した・書き換えたものなら "
                 "orina init で登録し直す。覚えがなければ、"
                 "次に vagrant を使う前に該当する行・"
                 "プラグインを控えて承認後に戻す",
        rollback="控えた行・プラグインを戻せば元に戻る",
        count=len(new))]

def check_packer_plugins(baseline_path: str,
                         home: str = "") -> list:
    """Packer プラグインが登録済みだけかを見る。

    init はプラグイン置き場配下のファイルの相対パス・
    リンク先・中身のハッシュを baseline へ登録する
    (0件でも登録済みとして残す)。追加・差し替えは
    boundary。名前・中身は所見へ残さない。登録が無い
    旧 baseline では沈黙し、削除も沈黙する。読めない
    場合は UNKNOWN。
    """
    baseline = guardian.load_baseline(baseline_path)
    if "known_packer_plugins" not in baseline:
        return []
    known = set(baseline["known_packer_plugins"])
    try:
        current = guardian.packer_plugins_hashes(home=home)
    except (OSError, ValueError):
        return [Finding(
            rule_id="R-ORINA-PACKER-PLUGINS-UNKNOWN",
            subject="packer-plugins",
            summary="Packer プラグインを確認できず、"
                    "未登録の項目が無いとは言えない",
            proposal="プラグイン置き場 "
                     "(~/.config/packer/plugins 等) の"
                     "形を確認する。読めない理由が"
                     "分からない間は増えていないとは"
                     "扱わない",
            rollback="確認だけなので戻しは不要")]
    new = [entry for entry in current if entry not in known]
    if not new:
        return []
    return [Finding(
        rule_id="R-ORINA-PACKER-PLUGINS-NEW",
        subject="packer-plugins",
        summary=f"登録されていない Packer プラグインが"
                f"{len(new)}件ある (追加・差し替え)",
        proposal="自分で入れた・更新したものなら "
                 "orina init で登録し直す。覚えがなければ、"
                 "次に packer を使う前に該当ファイルを"
                 "控えて承認後に戻す",
        rollback="控えたプラグインを戻せば元に戻る",
        count=len(new))]


def check_backup_freshness(record_path: str, as_of=None) -> list:
    """復元テスト記録からバックアップ鮮度を読み取りだけで見る。

    分類ごとに最新の実施記録だけを使い、その時点の
    last_success_age_hours に実施日からの経過の下限を足して
    24時間を超えることが確定する分類を boundary にする。
    実施日は日付だけなので、経過は (日数-1)*24 時間を下限とし、
    境界付近で確定できないものは古いとは言わない。新しい成功が
    記録されていないだけの可能性を含むため、所見は「記録上」と
    明示し、対処は最終成功の確認と記録更新の提案まで。記録が
    読めない・実施済み記録が無い・最終成功からの経過が未記録の
    分類は unknown とし、鮮度が保てているとは扱わない。所見が
    無いことは現在も24時間以内である証明ではない (記録の更新
    頻度に依存する)。ファイルは書き換えず、パスや記録の自由文は
    所見・台帳へ残さない。
    """
    if as_of is None:
        as_of = _today_date()
    if not isinstance(as_of, datetime.date) or isinstance(
            as_of, datetime.datetime):
        raise ValueError("as_of は日付で書く")
    try:
        doc = orina_restore_record.load(record_path)
    except orina_restore_record.RecordError:
        return [Finding(
            rule_id="R-ORINA-BACKUP-UNKNOWN",
            subject="backup",
            summary="復元テスト記録を読めずバックアップの"
                    "最終成功を確認できない",
            proposal="記録ファイルの置き場と形を確認する "
                     "(orina restore-record-check)。"
                     "バックアップ自体の実行は承認後",
            rollback="記録を直す前に元のファイルを消さない")]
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
    if not latest:
        return [Finding(
            rule_id="R-ORINA-BACKUP-UNKNOWN",
            subject="backup",
            summary="実施済みの復元テスト記録が無くバックアップの"
                    "最終成功を確認できない",
            proposal="復元テストを実施して最終成功からの経過を"
                     "記録する (手順は "
                     "docs/orina-backup-restore-test.md)。"
                     "復元の実行は承認後",
            rollback="記録が無い間は鮮度を保てていると扱わない")]
    stale, unknown = [], []
    for category in orina_restore_record.CATEGORIES:
        if category not in latest:
            continue
        tested_on, rows = latest[category]
        ages = [r["last_success_age_hours"] for r in rows]
        if any(age is None for age in ages):
            unknown.append(category)
            continue
        days = (as_of - datetime.date.fromisoformat(tested_on)).days
        elapsed_lower = max(0, days - 1) * 24 if days >= 1 else 0
        if max(ages) + elapsed_lower > orina_restore_record.FRESH_HOURS:
            stale.append(category)
    findings = []
    if stale:
        findings.append(Finding(
            rule_id="R-ORINA-BACKUP-STALE",
            subject="backup",
            summary="記録上、バックアップの最終成功から"
                    f"{orina_restore_record.FRESH_HOURS}時間超が"
                    f"確定する分類が{len(stale)}件ある "
                    f"({', '.join(stale)})。"
                    "新しい成功が未記録の可能性を含む",
            proposal="各分類のバックアップ最終成功を確認し、"
                     "成功していれば記録を更新、止まっていれば"
                     "原因を確認する。実行・設定変更は承認後",
            rollback="古い世代を消さず、確認が終わるまで"
                     "復元先を上書きしない",
            count=len(stale)))
    if unknown:
        findings.append(Finding(
            rule_id="R-ORINA-BACKUP-UNKNOWN",
            subject="backup",
            summary="最終成功からの経過が未記録で鮮度を"
                    f"確認できない分類が{len(unknown)}件ある "
                    f"({', '.join(unknown)})",
            proposal="次回の復元テストで最終成功からの経過を"
                     "記録する。復元の実行は承認後",
            rollback="記録が無い間は鮮度を保てていると扱わない",
            count=len(unknown)))
    return findings


def check_restore_deadline(record_path: str, as_of=None) -> list:
    """復元テストの四半期期限の到来を読み取りだけで見る。

    分類ごとに最後の合格日から QUARTER_DAYS (92日) 後を期限とし、
    期限が今日から RESTORE_DUE_SOON_DAYS (7日) 以内に来る分類を
    due-soon、期限を過ぎた分類と合格記録が無い分類を overdue と
    して boundary にする (週次サマリ・通知下書きの保守要対応と
    同じ物差し)。期限当日は期限切れではなく到来として扱い、
    8日先はまだ案内しない。不合格・未確認・未実施の placeholder
    は合格に数えず、期限を延ばさない。記録が読めない場合は
    unknown とし、期限を保てているとは扱わない。所見が無いことは
    記録に無い対象まで復旧できる証明ではない。所見へ残すのは
    分類・件数・期限日だけで、パスや記録の自由文は残さない。
    ファイルは書き換えず、復元の実行はしない。対処は実施日の
    決定と記録更新の提案まで。
    """
    if as_of is None:
        as_of = _today_date()
    if not isinstance(as_of, datetime.date) or isinstance(
            as_of, datetime.datetime):
        raise ValueError("as_of は日付で書く")
    try:
        doc = orina_restore_record.load(record_path)
    except orina_restore_record.RecordError:
        return [Finding(
            rule_id="R-ORINA-RESTORE-UNKNOWN",
            subject="restore_deadline",
            summary="復元テスト記録を読めず四半期期限を"
                    "確かめられない",
            proposal="記録ファイルの置き場と形を確認する "
                     "(orina restore-record-check)。"
                     "復元の実行は承認後",
            rollback="記録を直す前に元のファイルを消さない")]
    last_pass = {}
    for record in doc["records"]:
        if record["tested_on"] is None or record["result"] != "pass":
            continue
        category = record["category"]
        if category not in last_pass or \
                record["tested_on"] > last_pass[category]:
            last_pass[category] = record["tested_on"]
    overdue, never, due_soon = [], [], []
    for category in orina_restore_record.CATEGORIES:
        passed = last_pass.get(category)
        if passed is None:
            never.append(category)
            continue
        due = datetime.date.fromisoformat(passed) + datetime.timedelta(
            days=orina_restore_record.QUARTER_DAYS)
        if as_of > due:
            overdue.append((category, due))
        elif (due - as_of).days <= RESTORE_DUE_SOON_DAYS:
            due_soon.append((category, due))
    findings = []
    if overdue or never:
        parts = []
        if overdue:
            parts.append("期限切れ: " + ", ".join(
                f"{c} (期限 {due.isoformat()})"
                for c, due in overdue))
        if never:
            parts.append("合格記録なし: " + ", ".join(never))
        findings.append(Finding(
            rule_id="R-ORINA-RESTORE-OVERDUE",
            subject="restore_deadline",
            summary="復元テストの四半期期限を過ぎた・合格記録が"
                    f"無い分類が{len(overdue) + len(never)}件ある "
                    f"({' / '.join(parts)})",
            proposal="各分類の復元テスト実施日を決めて記録する "
                     "(手順は "
                     "docs/orina-backup-restore-test.md)。"
                     "復元の実行は承認後",
            rollback="合格記録が無い間は復旧できると扱わない",
            count=len(overdue) + len(never)))
    if due_soon:
        findings.append(Finding(
            rule_id="R-ORINA-RESTORE-DUE-SOON",
            subject="restore_deadline",
            summary=f"復元テストの四半期期限が"
                    f"{RESTORE_DUE_SOON_DAYS}日以内に来る分類が"
                    f"{len(due_soon)}件ある (" + ", ".join(
                        f"{c} (期限 {due.isoformat()})"
                        for c, due in due_soon) + ")",
            proposal="期限前に復元テストの実施日を決める "
                     "(手順は "
                     "docs/orina-backup-restore-test.md)。"
                     "復元の実行は承認後",
            rollback="期限を過ぎたら期限切れとして扱い直す",
            count=len(due_soon)))
    return findings


def check_revocation_inventory(inventory_path: str, as_of=None) -> list:
    """失効先インベントリの確認の古さを読み取りだけで見る。

    失効済み (revoked) 以外の entry について、last_reviewed が
    STALE_DAYS (90日) より古いものを stale、未確認 (null) と
    未来の日付を確認不能として boundary にする。ちょうど90日は
    古いとは言わない (orina_revocation.summarize と同じ物差し)。
    entry が1件も無い・読めない・形が違う場合も確認不能とし、
    失効先を把握できているとは扱わない。全件失効済みなら
    確認の古さは問わない。所見が無いことはインベントリが
    漏れなく完全である証明ではない (載っていない鍵・トークンは
    この確認では見えない)。所見へ残すのは分類と件数だけで、
    entry_id・パス・値は残さない。ファイルは書き換えず、失効・
    差し替えの実行はしない。対処は現物との突き合わせと
    last_reviewed 更新の提案まで。
    """
    if as_of is None:
        as_of = _today_date()
    if not isinstance(as_of, datetime.date) or isinstance(
            as_of, datetime.datetime):
        raise ValueError("as_of は日付で書く")
    try:
        doc = orina_revocation.load(inventory_path)
    except orina_revocation.InventoryError:
        return [Finding(
            rule_id="R-ORINA-REVOCATION-UNKNOWN",
            subject="revocation_inventory",
            summary="失効先インベントリを読めず確認の古さを"
                    "確かめられない",
            proposal="インベントリの置き場と形を確認する "
                     "(orina revocation-check)。"
                     "失効・差し替えの実行は承認後",
            rollback="直す前に元のファイルを消さない")]
    entries = [e for e in doc["entries"]
               if e["status"] != "revoked"]
    if not doc["entries"]:
        return [Finding(
            rule_id="R-ORINA-REVOCATION-UNKNOWN",
            subject="revocation_inventory",
            summary="失効先インベントリに entry が無く失効先を"
                    "把握できているか確かめられない",
            proposal="鍵・トークンの用途分類を記入する "
                     "(orina revocation-template)。"
                     "値は書かない",
            rollback="記入が無い間は把握できていると扱わない")]
    stale, unknown = [], []
    for entry in entries:
        reviewed = entry["last_reviewed"]
        if reviewed is None:
            unknown.append(entry)
            continue
        days = (as_of - datetime.date.fromisoformat(reviewed)).days
        if days < 0:
            unknown.append(entry)
        elif days > orina_revocation.STALE_DAYS:
            stale.append(entry)

    def kinds(rows):
        counts = {}
        for row in rows:
            counts[row["kind"]] = counts.get(row["kind"], 0) + 1
        return ", ".join(f"{kind} {counts[kind]}件"
                         for kind in orina_revocation.KINDS
                         if kind in counts)

    findings = []
    if stale:
        findings.append(Finding(
            rule_id="R-ORINA-REVOCATION-STALE",
            subject="revocation_inventory",
            summary=f"失効先インベントリの確認が"
                    f"{orina_revocation.STALE_DAYS}日超古い "
                    f"entry が{len(stale)}件ある ({kinds(stale)})",
            proposal="各 entry が今も有効か・失効手順が現物と"
                     "合うかを突き合わせて last_reviewed を"
                     "更新する。失効・差し替えの実行は承認後",
            rollback="古い entry を消さず、失効済みなら "
                     "status を revoked へ寄せる",
            count=len(stale)))
    if unknown:
        findings.append(Finding(
            rule_id="R-ORINA-REVOCATION-UNKNOWN",
            subject="revocation_inventory",
            summary="確認日が未記録か未来で古さを確かめられない "
                    f"entry が{len(unknown)}件ある "
                    f"({kinds(unknown)})",
            proposal="現物と突き合わせて確認日を記録する。"
                     "失効・差し替えの実行は承認後",
            rollback="記録が無い間は把握できていると扱わない",
            count=len(unknown)))
    return findings


def check_windows_host(host: WindowsHost, run=_run,
                       clock=time.perf_counter, timing=None) -> list:
    """1台分を巡回する。到達不能なら所見1件で止め、更新確認を

    重ねて同じ原因の boundary を増やさない。他の機体の巡回は
    呼び出し側で続ける。timing へは SSH 2回分 (sshd 設定・
    更新状態) の所要時間と結果分類だけを残し、接続先や出力は
    残さない。到達不能時は更新側を呼ばないため1件だけ残る。
    """
    if not isinstance(host, WindowsHost):
        raise ValueError("WindowsHost が必要")

    def note(part, started, outcome):
        if timing is not None:
            timing.append({
                "part": part,
                "duration_ms": round(
                    max(0.0, clock() - started) * 1000, 3),
                "outcome": outcome,
            })

    cmd = _ssh_cmd(host.target, _WINDOWS_CONFIG_REMOTE,
                   known_hosts=host.known_hosts,
                   proxy_command=host.proxy_command,
                   identity=host.identity)
    started = clock()
    code, out = run(cmd, timeout=60)
    if code != 0:
        note("sshd", started,
             "offline" if host.expected_offline else "unreachable")
        return [_unreachable_finding(host)]
    note("sshd", started, "ok")
    findings = _sshd_finding(out, host.label)
    started = clock()
    updates = check_windows_updates(
        host.target, known_hosts=host.known_hosts,
        proxy_command=host.proxy_command, identity=host.identity,
        label=host.label, run=run)
    note("update", started,
         "unknown" if any(f.rule_id == "R-ORINA-UPDATE-UNKNOWN"
                          for f in updates) else "ok")
    return findings + updates


def normalize_windows_hosts(windows_ssh: str = "",
                            ssh_known_hosts: str = "",
                            ssh_proxy: str = "",
                            ssh_identity: str = "",
                            windows_hosts=()) -> list:
    """従来の単一指定と名前つき複数機を1つの一覧へそろえる。"""
    hosts = []
    if windows_ssh:
        hosts.append(WindowsHost(
            "windows", windows_ssh, ssh_known_hosts, ssh_proxy,
            ssh_identity))
    for item in windows_hosts or ():
        if isinstance(item, WindowsHost):
            hosts.append(item)
        elif isinstance(item, dict):
            hosts.append(WindowsHost(
                label=item.get("label", ""),
                target=item.get("target", item.get("ssh", "")),
                known_hosts=item.get("known_hosts", ""),
                proxy_command=item.get(
                    "proxy_command", item.get("proxy", "")),
                identity=item.get("identity", ""),
                expected_offline=item.get("expected_offline", False)))
        else:
            raise ValueError("windows_hosts の形が不正")
    labels = [h.label for h in hosts]
    if len(set(labels)) != len(labels):
        raise ValueError("Windows機のlabelが重複している")
    return hosts


def _is_acquisition_failure(finding) -> bool:
    """取得失敗か。確認不能 (-UNKNOWN)・到達不能・ステップ失敗。

    想定内停止 (HOST-OFFLINE) は取得できていないが失敗には
    数えない。露出が確定した所見とも分ける。apt の一覧が
    無い・古いのは apt が成功して状態が分かったものなので
    取得失敗ではなく、原因分類で分ける。
    """
    if finding.cause in APT_UNKNOWN_CAUSES:
        return finding.cause in APT_ACQUISITION_FAILURE_CAUSES
    return (finding.rule_id.endswith("-UNKNOWN")
            or finding.rule_id in ("R-ORINA-HOST-UNREACHABLE",
                                   "R-ORINA-CHECK-FAILED"))


def _children_cpu_seconds():
    """終了し回収済みの子プロセスの累積CPU時間 (秒)。

    読めなければ None。subprocess.run は子を回収してから戻るため、
    実行前後の差分がその回の子プロセス側CPU時間になる。
    """
    try:
        import resource
        usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    except Exception:
        return None
    return usage.ru_utime + usage.ru_stime


def patrol(*, ledger_path: str, baseline_path: str,
           windows_ssh: str = "", ssh_known_hosts: str = "",
           ssh_proxy: str = "", ssh_identity: str = "",
           tailnet_state_path: str = "",
           accept_tailnet_changes: bool = False,
           secret_paths=(), check_secrets: bool = True,
           authorized_keys_paths=(), user_unit_dirs=(),
           windows_hosts=(), restore_record_path: str = "",
           revocation_inventory_path: str = "",
           record: bool = True, clock=time.perf_counter,
           cpu_clock=time.process_time,
           children_cpu_fn=_children_cpu_seconds,
           platform_name=None) -> dict:
    """巡回して所見を台帳へ記録し、提案つきで返す。実行はしない。

    windows_hosts は名前つきの複数機 (例: lenovo / fmv)。1台が
    到達不能でも他の機体の巡回は続ける。

    timing へステップごとの所要時間 (ms) と取得失敗の内訳を
    実測で残す。各ステップには壁時計 (duration_ms) に加えて
    CPU時間 (cpu_ms = 自プロセス + 回収済み子プロセス) と
    off-CPU (off_cpu_ms = 壁時計 - CPU時間、実行待ち・I/O待ち)
    を併記する。子CPUが読めなければ cpu_ms / off_cpu_ms は
    None とし、自CPUだけで代用しない。子が並列に働くと
    CPU時間が壁時計を超え off_cpu_ms が負になりうるため、
    負もそのまま残す。ステップが例外で落ちても巡回全体は止めず、
    CHECK-FAILED の所見1件と例外の型名だけ (本文は残さない)
    を記録して次のステップへ進む。以前は ss / apt / tailscale
    の不在やタイムアウトで巡回ごと落ち、失敗が数えられなかった。
    """
    hosts = normalize_windows_hosts(
        windows_ssh, ssh_known_hosts, ssh_proxy, ssh_identity,
        windows_hosts)

    def restore_checks():
        fresh = check_backup_freshness(restore_record_path)
        deadline = check_restore_deadline(restore_record_path)
        # 記録が読めない場合は鮮度側の確認不能と原因が同じなので、
        # 期限側の確認不能を重ねて boundary を増やさない。
        if (len(deadline) == 1
                and deadline[0].rule_id == "R-ORINA-RESTORE-UNKNOWN"
                and any(f.rule_id == "R-ORINA-BACKUP-UNKNOWN"
                        for f in fresh)):
            return fresh
        return fresh + deadline

    # Windows単体では ss/apt が無く、Linux向けステップをそのまま
    # 回すと正常でも毎回「確認できなかった」所見で沈黙できない。
    # 待ち受けは netstat、更新はローカル Windows Update へ寄せる
    windows = (os.name if platform_name is None
               else platform_name) == "nt"
    steps = [
        ("listening", lambda: check_listening(
            platform_name=platform_name)),
        ("local-sshd", lambda: check_local_sshd(
            platform_name=platform_name)),
        ("windows-updates", check_local_windows_updates) if windows
        else ("apt-updates", check_apt_updates),
        ("ledger", lambda: check_ledger(ledger_path)),
        ("baseline", lambda: check_baseline(baseline_path)),
        ("authorized-keys", lambda: check_authorized_keys(
            baseline_path,
            paths=list(authorized_keys_paths)
            if authorized_keys_paths else None)),
    ]
    if not windows:
        steps.append(("user-units", lambda: check_user_units(
            baseline_path,
            dirs=list(user_unit_dirs) if user_unit_dirs else None)))
        steps.append(("crontab", lambda: check_crontab(
            baseline_path)))
        steps.append(("shell-rc", lambda: check_shell_rc(
            baseline_path)))
        steps.append(("autostart", lambda: check_autostart(
            baseline_path)))
        steps.append(("git-config", lambda: check_git_config(
            baseline_path)))
        steps.append(("environment-d",
                      lambda: check_environment_d(baseline_path)))
        steps.append(("dbus-services",
                      lambda: check_dbus_services(baseline_path)))
        steps.append(("desktop-entries",
                      lambda: check_desktop_entries(baseline_path)))
        steps.append(("python-startup",
                      lambda: check_python_startup(baseline_path)))
        steps.append(("native-messaging",
                      lambda: check_native_messaging(
                          baseline_path)))
        steps.append(("fish-startup",
                      lambda: check_fish_startup(
                          baseline_path)))
        steps.append(("editor-startup",
                      lambda: check_editor_startup(
                          baseline_path)))
        steps.append(("terminal-startup",
                      lambda: check_terminal_startup(
                          baseline_path)))
        steps.append(("session-startup",
                      lambda: check_session_startup(
                          baseline_path)))
        steps.append(("systemd-generators",
                      lambda: check_systemd_generators(
                          baseline_path)))
        steps.append(("ld-preload",
                      lambda: check_ld_preload(baseline_path)))
        steps.append(("system-cron",
                      lambda: check_system_cron(baseline_path)))
        steps.append(("system-units",
                      lambda: check_system_units(baseline_path)))
        steps.append(("pam-config",
                      lambda: check_pam_config(baseline_path)))
        steps.append(("sudoers-config",
                      lambda: check_sudoers_config(
                          baseline_path)))
        steps.append(("privileged-accounts",
                      lambda: check_privileged_accounts(
                          baseline_path)))
        steps.append(("udev-rules",
                      lambda: check_udev_rules(baseline_path)))
        steps.append(("kernel-module-config",
                      lambda: check_kernel_module_config(
                          baseline_path)))
        steps.append(("apt-config",
                      lambda: check_apt_config(baseline_path)))
        steps.append(("system-shell-startup",
                      lambda: check_system_shell_startup(
                          baseline_path)))
        steps.append(("ca-trust",
                      lambda: check_ca_trust(baseline_path)))
        steps.append(("name-resolution",
                      lambda: check_name_resolution(
                          baseline_path)))
        steps.append(("system-package-repos",
                      lambda: check_system_package_repos(
                          baseline_path)))
        steps.append(("system-generators",
                      lambda: check_system_generators(
                          baseline_path)))
        steps.append(("polkit-rules",
                      lambda: check_polkit_rules(
                          baseline_path)))
        steps.append(("network-hooks",
                      lambda: check_network_hooks(
                          baseline_path)))
        steps.append(("logrotate-config",
                      lambda: check_logrotate_config(
                          baseline_path)))
        steps.append(("sysctl-config",
                      lambda: check_sysctl_config(
                          baseline_path)))
        steps.append(("sysv-init",
                      lambda: check_sysv_init(baseline_path)))
        steps.append(("tmpfiles-sysusers",
                      lambda: check_tmpfiles_sysusers(
                          baseline_path)))
        steps.append(("boot-hooks",
                      lambda: check_boot_hooks(baseline_path)))
        steps.append(("boot-loader",
                      lambda: check_boot_loader(baseline_path)))
        steps.append(("motd-scripts",
                      lambda: check_motd_scripts(baseline_path)))
        steps.append(("binfmt-config",
                      lambda: check_binfmt_config(
                          baseline_path)))
        steps.append(("scheduled-jobs",
                      lambda: check_scheduled_jobs(
                          baseline_path)))
        steps.append(("launchd-jobs",
                      lambda: check_launchd_jobs(
                          baseline_path)))
        steps.append(("audit-config",
                      lambda: check_audit_config(
                          baseline_path)))
        steps.append(("syslog-config",
                      lambda: check_syslog_config(
                          baseline_path)))
        steps.append(("firewall-config",
                      lambda: check_firewall_config(
                          baseline_path)))
        steps.append(("vpn-config",
                      lambda: check_vpn_config(
                          baseline_path)))
        steps.append(("fail2ban-config",
                      lambda: check_fail2ban_config(
                          baseline_path)))
        steps.append(("cloud-init-config",
                      lambda: check_cloud_init_config(
                          baseline_path)))
        steps.append(("container-runtime-config",
                      lambda: check_container_runtime_config(
                          baseline_path)))
        steps.append(("mail-config",
                      lambda: check_mail_config(
                          baseline_path)))
        steps.append(("web-server-config",
                      lambda: check_web_server_config(
                          baseline_path)))
        steps.append(("database-config",
                      lambda: check_database_config(
                          baseline_path)))
        steps.append(("directory-service-config",
                      lambda: check_directory_service_config(
                          baseline_path)))
        steps.append(("display-manager-config",
                      lambda: check_display_manager_config(
                          baseline_path)))
        steps.append(("file-sharing-config",
                      lambda: check_file_sharing_config(
                          baseline_path)))
        steps.append(("proxy-config",
                      lambda: check_proxy_config(
                          baseline_path)))
        steps.append(("dns-server-config",
                      lambda: check_dns_server_config(
                          baseline_path)))
        steps.append(("dhcp-server-config",
                      lambda: check_dhcp_server_config(
                          baseline_path)))
        steps.append(("time-sync-config",
                      lambda: check_time_sync_config(
                          baseline_path)))
        steps.append(("backup-config",
                      lambda: check_backup_config(
                          baseline_path)))
        steps.append(("monitoring-config",
                      lambda: check_monitoring_config(
                          baseline_path)))
        steps.append(("message-broker-config",
                      lambda: check_message_broker_config(
                          baseline_path)))
        steps.append(("ci-runner-config",
                      lambda: check_ci_runner_config(
                          baseline_path)))
        steps.append(("mac-policy-config",
                      lambda: check_mac_policy_config(
                          baseline_path)))
        steps.append(("package-signing-keys",
                      lambda: check_package_signing_keys(
                          baseline_path)))
        steps.append(("account-defaults",
                      lambda: check_account_defaults(
                          baseline_path)))
        steps.append(("mount-config",
                      lambda: check_mount_config(
                          baseline_path)))
        steps.append(("openssl-config",
                      lambda: check_openssl_config(
                          baseline_path)))
    # SSH クライアント設定は Windows 単体でも同じ置き場
    steps.append(("ssh-config",
                  lambda: check_ssh_config(baseline_path)))
    # Gradle 初期化スクリプトも Windows 単体で同じ置き場
    steps.append(("gradle-init",
                  lambda: check_gradle_init(baseline_path)))
    # クラウドCLI資格情報の実行系設定も Windows 単体で同じ置き場
    steps.append(("credential-exec",
                  lambda: check_credential_exec(baseline_path)))
    # GnuPG設定も Windows 単体で同じ置き場
    steps.append(("gnupg-config",
                  lambda: check_gnupg_config(baseline_path)))
    # SSHホスト信頼も Windows 単体で同じ置き場
    steps.append(("ssh-host-trust",
                  lambda: check_ssh_host_trust(
                      baseline_path)))
    # HTTPクライアント設定も Windows 単体で同じ置き場
    steps.append(("http-client-config",
                  lambda: check_http_client_config(
                      baseline_path)))
    # ブラウザ拡張機能も Windows 単体で同じ置き場
    steps.append(("browser-extensions",
                  lambda: check_browser_extensions(
                      baseline_path)))
    # IDE拡張機能も Windows 単体で同じ置き場
    steps.append(("ide-extensions",
                  lambda: check_ide_extensions(
                      baseline_path)))
    # MCPサーバー設定も Windows 単体で同じ置き場
    steps.append(("mcp-servers",
                  lambda: check_mcp_servers(
                      baseline_path)))
    # AIエージェントhooks設定も Windows 単体で同じ置き場
    steps.append(("agent-hooks",
                  lambda: check_agent_hooks(
                      baseline_path)))
    # AIエージェント権限設定も Windows 単体で同じ置き場
    steps.append(("agent-permissions",
                  lambda: check_agent_permissions(
                      baseline_path)))
    # AIエージェント指示・スキルも Windows 単体で同じ置き場
    steps.append(("agent-instructions",
                  lambda: check_agent_instructions(
                      baseline_path)))
    # 開発ツール自動実行設定も Windows 単体で同じ置き場
    steps.append(("dev-autoexec",
                  lambda: check_dev_autoexec(
                      baseline_path)))
    # kubeconfig 接続先も Windows 単体で同じ置き場
    steps.append(("kubeconfig-trust",
                  lambda: check_kubeconfig_trust(
                      baseline_path)))
    # Helm リポジトリも Windows 単体で同じ置き場
    steps.append(("helm-repos",
                  lambda: check_helm_repos(
                      baseline_path)))
    # Terraform CLI 設定も Windows 単体で同じ置き場
    steps.append(("terraform-config",
                  lambda: check_terraform_config(
                      baseline_path)))
    # Ansible 設定も Windows 単体で同じ置き場
    steps.append(("ansible-config",
                  lambda: check_ansible_config(
                      baseline_path)))
    # Vagrant 設定も Windows 単体で同じ置き場
    steps.append(("vagrant-config",
                  lambda: check_vagrant_config(
                      baseline_path)))
    # Packer プラグインも Windows 単体で同じ置き場
    steps.append(("packer-plugins",
                  lambda: check_packer_plugins(
                      baseline_path)))
    # パッケージ取得先設定も Windows 単体で同じ置き場
    steps.append(("package-config",
                  lambda: check_package_config(baseline_path)))
    # PowerShell 等の起動ファイルも Windows 単体で同じ置き場
    steps.append(("alt-shell-startup",
                  lambda: check_alt_shell_startup(
                      baseline_path)))
    # Windows 自動起動も Windows 単体で同じ置き場
    steps.append(("windows-autostart",
                  lambda: check_windows_autostart(
                      baseline_path)))
    # Windows タスク定義も Windows 単体で同じ置き場
    steps.append(("windows-tasks",
                  lambda: check_windows_tasks(
                      baseline_path)))
    # Windows サービス登録も Windows 単体で同じ置き場
    steps.append(("windows-services",
                  lambda: check_windows_services(
                      baseline_path)))
    # Windows レジストリ永続化も Windows 単体で同じ置き場
    steps.append(("windows-registry-persistence",
                  lambda: check_windows_registry_persistence(
                      baseline_path)))
    # Windows WMI イベント購読も Windows 単体で同じ置き場
    steps.append(("windows-wmi-persistence",
                  lambda: check_windows_wmi_persistence(
                      baseline_path)))
    if check_secrets:
        steps.append(("secret-permissions", lambda:
                      check_secret_permissions(
                          extra_paths=secret_paths)))
    if tailnet_state_path:
        steps.append(("tailnet", lambda: check_tailnet(
            tailnet_state_path,
            accept_changes=accept_tailnet_changes)))
    if restore_record_path:
        steps.append(("restore-record", restore_checks))
    if revocation_inventory_path:
        steps.append(("revocation-inventory", lambda:
                      check_revocation_inventory(
                          revocation_inventory_path)))
    substeps = {}
    for host in hosts:
        rows = []
        substeps[f"windows:{host.label}"] = rows
        steps.append((f"windows:{host.label}",
                      lambda host=host, rows=rows:
                      check_windows_host(host, clock=clock,
                                         timing=rows)))

    findings = []
    step_rows = []
    started_all = clock()
    def read_children():
        try:
            value = children_cpu_fn()
        except Exception:
            return None
        if value is None:
            return None
        value = float(value)
        return value if value == value and abs(value) != float("inf") \
            else None

    for name, run_step in steps:
        started = clock()
        cpu_started = cpu_clock()
        children_started = read_children()
        error = ""
        try:
            got = run_step()
        except Exception as exc:  # 1ステップの失敗で巡回を止めない
            error = type(exc).__name__
            got = [Finding(
                rule_id="R-ORINA-CHECK-FAILED",
                subject=f"patrol:{name}",
                summary=f"巡回ステップ {name} が失敗した ({error})",
                proposal="手元で同じ確認が通るか確かめる。"
                         "例外の本文は台帳へ残していない",
                rollback="確認だけなので戻しは不要")]
        children_after = read_children()
        self_cpu_ms = round(
            max(0.0, cpu_clock() - cpu_started) * 1000, 3)
        duration_ms = round(max(0.0, clock() - started) * 1000, 3)
        if children_started is None or children_after is None:
            children_cpu_ms = None
            cpu_ms = None
            off_cpu_ms = None
        else:
            children_cpu_ms = round(max(
                0.0, children_after - children_started) * 1000, 3)
            cpu_ms = round(self_cpu_ms + children_cpu_ms, 3)
            off_cpu_ms = round(duration_ms - cpu_ms, 3)
        failures = sum(1 for f in got if _is_acquisition_failure(f))
        causes = {}
        for f in got:
            if f.cause:
                causes[f.cause] = causes.get(f.cause, 0) + 1
        step_rows.append({
            "step": name,
            "duration_ms": duration_ms,
            "cpu_ms": cpu_ms,
            "self_cpu_ms": self_cpu_ms,
            "children_cpu_ms": children_cpu_ms,
            "off_cpu_ms": off_cpu_ms,
            "findings": len(got),
            "acquisition_failures": failures,
            "unknown_by_cause": dict(sorted(causes.items())),
            "error": error,
            "substeps": substeps.get(name, []),
        })
        findings += got
    checks_ms = round(max(0.0, clock() - started_all) * 1000, 3)
    if not findings:
        findings = [Finding(rule_id="R-ORINA-OK", subject="patrol",
                            summary="巡回範囲に異常なし")]
    record_started = clock()
    if record:
        for finding in findings:
            verdict, quote = RULES[finding.rule_id]
            decision = policy.Decision(
                verdict, finding.rule_id, quote, finding.summary)
            canonical = hashlib.sha256(
                f"{finding.rule_id}|{finding.subject}".encode()
            ).hexdigest()
            row = ledger.append(
                ledger_path, tier="light", source=SOURCE,
                actor=ACTOR, action=ACTION, decision=decision,
                input_text=canonical,
                target=canonical[:16], result="observed",
                policy_version=policy.POLICY_VERSION,
                detail={"count": finding.count,
                        "subject": finding.subject[:64],
                        **({"cause": finding.cause}
                           if finding.cause else {})})
            finding.task_id = row["task_id"]
    record_ms = round(max(0.0, clock() - record_started) * 1000, 3)
    slowest = max(step_rows, key=lambda r: r["duration_ms"],
                  default=None)
    return {
        "windows_hosts": [h.label for h in hosts],
        "findings": findings,
        "boundary": sum(1 for f in findings
                        if f.verdict == "boundary"),
        "deny": sum(1 for f in findings if f.verdict == "deny"),
        "allow": sum(1 for f in findings if f.verdict == "allow"),
        "timing": {
            "steps": step_rows,
            "checks_ms": checks_ms,
            "record_ms": record_ms,
            "total_ms": round(checks_ms + record_ms, 3),
            "acquisition_failures": sum(
                r["acquisition_failures"] for r in step_rows),
            "failures_by_step": {
                r["step"]: r["acquisition_failures"]
                for r in step_rows if r["acquisition_failures"]},
            "unknown_by_cause": {
                cause: sum(r["unknown_by_cause"].get(cause, 0)
                           for r in step_rows)
                for cause in sorted({
                    c for r in step_rows
                    for c in r["unknown_by_cause"]})},
            "slowest_step": slowest["step"] if slowest else None,
            # ステップ合計のCPU / off-CPU。1つでも読めなければ
            # 合計を作らず None (部分合計で率を作らない)
            "steps_cpu_ms": (
                round(sum(r["cpu_ms"] for r in step_rows), 3)
                if step_rows and all(
                    r["cpu_ms"] is not None for r in step_rows)
                else None),
            "steps_off_cpu_ms": (
                round(sum(r["off_cpu_ms"] for r in step_rows), 3)
                if step_rows and all(
                    r["off_cpu_ms"] is not None for r in step_rows)
                else None),
        },
    }

_SAFE_SUBJECT = re.compile(r"[a-z0-9][a-z0-9:_-]{0,63}\Z")
# cause を台帳 detail へ残す前の行は、check_apt_updates が生成した
# 要約文型そのものからだけ原因を復元する。文型に合わない行は
# unclassified とし、自由文から推測しない。要約自体は集計へ出さない
_APT_LEGACY_SUMMARIES = (
    ("command-failed", re.compile(
        r"apt の更新状態を確認できなかった\Z")),
    ("lists-missing", re.compile(
        r"更新は0件だが apt の一覧が無いため最新とは言えない\Z")),
    ("lists-stale", re.compile(
        r"更新は0件だが apt の一覧が\d+日前のものため"
        r"最新とは言えない\Z")),
)


def _apt_unknown_cause(row, detail, rule_id, subject):
    """apt UPDATE-UNKNOWN の (原因分類, 分類の出所) を返す。

    対象でない行は ("", "")。detail の cause が既知の分類なら
    それを使い、無い旧行だけ生成済み要約の文型で復元する。
    """
    if rule_id != "R-ORINA-UPDATE-UNKNOWN" or subject != "local:apt":
        return "", ""
    cause = detail.get("cause") if isinstance(detail, dict) else ""
    if cause in APT_UNKNOWN_CAUSES:
        return cause, "detail"
    reason = row.get("decision_reason")
    if isinstance(reason, str):
        for name, pattern in _APT_LEGACY_SUMMARIES:
            if pattern.match(reason):
                return name, "legacy-summary"
    return "unclassified", "none"


def _patrol_row_key(row):
    """台帳行から (時刻, ルール, 対象分類, 原因, 出所) を取り出す。

    巡回所見でない行・未知ルール・読めない時刻は None。
    対象分類は分類らしい形のときだけ残し、それ以外は
    unknown-subject へ寄せて生の値を集計へ持ち込まない。
    """
    if not isinstance(row, dict):
        return None
    if row.get("source") != SOURCE or row.get("action") != ACTION:
        return None
    rule_id = row.get("rule_id")
    if rule_id not in RULES:
        return None
    try:
        ts = datetime.datetime.fromisoformat(str(row.get("ts", "")))
    except ValueError:
        return None
    if ts.tzinfo is None:
        return None
    detail = row.get("detail")
    subject = detail.get("subject") if isinstance(detail, dict) else ""
    if not isinstance(subject, str) or not _SAFE_SUBJECT.match(subject):
        subject = "unknown-subject"
    cause, cause_source = _apt_unknown_cause(
        row, detail, rule_id, subject)
    return ts, rule_id, subject, cause, cause_source


def _apt_unknown_summary(summaries, entries) -> dict:
    """apt UPDATE-UNKNOWN の原因別件数と連続回数。

    連続回数は最新回から遡って途切れるまでの巡回数で、原因別は
    その原因が出た巡回が続く間だけ数える。最新回に出ていない
    原因の連続は0。行数と巡回数は分けて出す。
    """
    by_cause, by_source = {}, {}
    for _ts, _rule, _subject, cause, source in entries:
        if not cause:
            continue
        by_cause[cause] = by_cause.get(cause, 0) + 1
        by_source[source] = by_source.get(source, 0) + 1

    def streak(cause=None):
        count = 0
        for summary in reversed(summaries):
            causes = summary["_apt_causes"]
            if cause is None:
                present = bool(causes)
            else:
                present = cause in causes
            if not present:
                break
            count += 1
        return count

    latest_causes = (sorted(summaries[-1]["_apt_causes"])
                     if summaries else [])
    return {
        "rows": sum(by_cause.values()),
        "runs_with_finding": sum(
            1 for summary in summaries if summary["_apt_causes"]),
        "by_cause": dict(sorted(by_cause.items())),
        "by_classification_source": dict(sorted(by_source.items())),
        "acquisition_failure_rows": by_cause.get("command-failed", 0),
        "lists_rows": (by_cause.get("lists-missing", 0)
                       + by_cause.get("lists-stale", 0)),
        "unclassified_rows": by_cause.get("unclassified", 0),
        "latest_causes": latest_causes,
        "current_streak_runs": streak(),
        "current_streak_by_cause": {
            cause: streak(cause) for cause in latest_causes},
    }


def summarize_patrol_history(rows, *, run_gap_seconds=300) -> dict:
    """実巡回の台帳行を巡回単位へまとめ、最新回と前回の差分と

    誤報候補の分類を集計する。読み取りのみで対処はしない。

    巡回1回分の所見はまとめて台帳へ書かれるため、前行から
    run_gap_seconds を超えて空いたら次の巡回として分ける。
    誤報候補は確定した誤報ではない。分類は次の4つで、重なり
    うる: duplicate-overcount (同じルール・対象分類が1回の中
    で複数行あり件数が膨らむ)、measurement-unknown (確認不能
    で、露出が確定した所見ではない)、persistent-unchanged
    (前回から変わらず残り、既知として受け入れるか本物の
    未対処か人の判断が要る)、expected-allow (想定内の allow)。
    確定した誤報は本人の ok 反応でしか数えない。apt の
    UPDATE-UNKNOWN は原因 (取得失敗 command-failed / 一覧なし
    lists-missing / 一覧が古い lists-stale / 分類不能
    unclassified) ごとに件数と連続回数を分け、取得失敗の行数と
    一覧側の行数を混ぜない。
    """
    if (isinstance(run_gap_seconds, bool)
            or not isinstance(run_gap_seconds, int)
            or run_gap_seconds <= 0):
        raise ValueError("run_gap_seconds が不正")
    entries = sorted(
        (e for e in (_patrol_row_key(r) for r in rows or ())
         if e is not None),
        key=lambda e: e[0])
    runs = []  # 各要素は [(ts, rule_id, subject, cause, 出所), ...]
    for entry in entries:
        if (not runs or (entry[0] - runs[-1][-1][0]).total_seconds()
                > run_gap_seconds):
            runs.append([])
        runs[-1].append(entry)

    def run_summary(run):
        keys = {}
        by_verdict = {"allow": 0, "boundary": 0, "deny": 0}
        by_rule = {}
        apt_causes = {}
        for _ts, rule_id, subject, cause, _src in run:
            keys[(rule_id, subject)] = keys.get((rule_id, subject), 0) + 1
            by_verdict[RULES[rule_id][0]] += 1
            by_rule[rule_id] = by_rule.get(rule_id, 0) + 1
            if cause:
                apt_causes[cause] = apt_causes.get(cause, 0) + 1
        return {
            "started_at": run[0][0].isoformat(),
            "findings": len(run),
            "unique_keys": len(keys),
            "duplicate_excess": len(run) - len(keys),
            "by_verdict": by_verdict,
            "by_rule": dict(sorted(by_rule.items())),
            "_keys": keys,
            "_apt_causes": apt_causes,
        }

    summaries = [run_summary(run) for run in runs]
    latest = summaries[-1] if summaries else None
    previous = summaries[-2] if len(summaries) >= 2 else None
    result = {
        "runs": len(summaries),
        "patrol_rows": len(entries),
        "latest": None,
        "previous": None,
        "diff": None,
        "false_positive_candidates": None,
        "apt_update_unknown": None,
    }
    if latest is None:
        # 巡回行が無くても apt 集計は0として出す (未測定ではない)
        result["apt_update_unknown"] = _apt_unknown_summary(
            summaries, entries)
        return result

    def public(summary):
        if summary is None:
            return None
        return {k: v for k, v in summary.items()
                if not k.startswith("_")}

    result["latest"] = public(latest)
    result["previous"] = public(previous)
    latest_keys = set(latest["_keys"])
    previous_keys = set(previous["_keys"]) if previous else set()
    fmt = lambda keys: sorted(f"{r}|{s}" for r, s in keys)
    # 最新回の各キーが何回連続で出ているか (最新回を含む)
    streaks = {}
    for key in latest_keys:
        streak = 0
        for summary in reversed(summaries):
            if key not in summary["_keys"]:
                break
            streak += 1
        streaks[f"{key[0]}|{key[1]}"] = streak
    result["diff"] = {
        "new": fmt(latest_keys - previous_keys) if previous else [],
        "resolved": fmt(previous_keys - latest_keys) if previous else [],
        "persistent": fmt(latest_keys & previous_keys) if previous else [],
        "findings_delta": (
            latest["findings"] - previous["findings"]
            if previous else None),
        "streaks": dict(sorted(streaks.items())),
    }
    candidates = {
        "duplicate-overcount": fmt(
            k for k, n in latest["_keys"].items() if n > 1),
        "measurement-unknown": fmt(
            k for k in latest_keys if k[0].endswith("-UNKNOWN")),
        "persistent-unchanged": (
            fmt(latest_keys & previous_keys) if previous else []),
        "expected-allow": fmt(
            k for k in latest_keys if RULES[k[0]][0] == "allow"),
    }
    result["false_positive_candidates"] = {
        "by_class": {name: len(keys)
                     for name, keys in candidates.items()},
        "keys_by_class": candidates,
        "duplicate_excess": latest["duplicate_excess"],
        "confirmed_false_positives": None,  # 本人の ok 反応が要る
    }
    result["apt_update_unknown"] = _apt_unknown_summary(
        summaries, entries)
    return result


def _duration_stats(values):
    """所要時間 (ms) の列を中央値・最小・最大・ばらつきへまとめる。"""
    if not values:
        return None
    mean = statistics.fmean(values)
    stdev = statistics.pstdev(values)
    return {
        "n": len(values),
        "median_ms": round(statistics.median(values), 3),
        "min_ms": round(min(values), 3),
        "max_ms": round(max(values), 3),
        "mean_ms": round(mean, 3),
        "stdev_ms": round(stdev, 3),
        # 平均に対する相対的なばらつき。平均が計測分解能以下では
        # 比が意味を持たないため出さない
        "cv": round(stdev / mean, 3) if mean >= 0.01 else None,
        "max_min_ratio": (round(max(values) / min(values), 3)
                          if min(values) > 0 else None),
    }


def summarize_patrol_runs(payloads) -> dict:
    """連続巡回 (patrol の戻り値の列) の所見の安定性と所要時間を集計する。

    所見は (ルール, 対象分類) のキーで比べ、回ごとの新規・解消・
    継続と、出たり消えたりするキー (flapping) を数える。対象分類は
    分類らしい形のときだけ残し、それ以外は unknown-subject へ寄せて
    生の値を集計へ持ち込まない。所要時間は合計とステップごとに
    中央値・最小・最大・変動係数を出す。読み取り集計のみで、
    対処も記録もしない。入力が空なら未測定として None を返す。
    """
    payloads = list(payloads or ())
    if not payloads:
        return {"runs": 0, "findings": None, "transitions": None,
                "timing": None, "acquisition_failures": None}
    key_sets = []
    findings_per_run = []
    duplicate_excess_per_run = []
    verdicts_per_run = []
    for payload in payloads:
        findings = payload.get("findings") or []
        keys = []
        for finding in findings:
            rule_id = getattr(finding, "rule_id", "")
            if rule_id not in RULES:
                rule_id = "unknown-rule"
            subject = getattr(finding, "subject", "")
            if (not isinstance(subject, str)
                    or not _SAFE_SUBJECT.match(subject)):
                subject = "unknown-subject"
            keys.append(f"{rule_id}|{subject}")
        key_sets.append(set(keys))
        findings_per_run.append(len(findings))
        duplicate_excess_per_run.append(len(keys) - len(set(keys)))
        verdicts_per_run.append({
            verdict: payload.get(verdict, 0)
            for verdict in ("allow", "boundary", "deny")})
    transitions = []
    for previous, current in zip(key_sets, key_sets[1:]):
        transitions.append({
            "new": sorted(current - previous),
            "resolved": sorted(previous - current),
            "persistent": sorted(previous & current),
        })
    ever = set().union(*key_sets)
    always = set.intersection(*key_sets)
    # 出現が2回以上切り替わるキー (出る→消える→出る等) は不安定
    flapping = []
    for key in sorted(ever):
        presence = [key in keys for keys in key_sets]
        switches = sum(1 for a, b in zip(presence, presence[1:])
                       if a != b)
        if switches >= 2:
            flapping.append(key)
    step_values = {}
    step_errors = {}
    slowest_counts = {}
    failures_per_run = []
    causes_total = {}
    for payload in payloads:
        timing = payload.get("timing") or {}
        failures_per_run.append(timing.get("acquisition_failures", 0))
        for cause, count in (timing.get("unknown_by_cause")
                             or {}).items():
            causes_total[cause] = causes_total.get(cause, 0) + count
        slowest = timing.get("slowest_step")
        if slowest:
            slowest_counts[slowest] = slowest_counts.get(slowest, 0) + 1
        for row in timing.get("steps") or []:
            step_values.setdefault(row["step"], []).append(
                row["duration_ms"])
            if row.get("error"):
                step_errors[row["step"]] = (
                    step_errors.get(row["step"], 0) + 1)
    return {
        "runs": len(payloads),
        "findings": {
            "per_run": findings_per_run,
            "duplicate_excess_per_run": duplicate_excess_per_run,
            "verdicts_per_run": verdicts_per_run,
            "unique_keys_ever": len(ever),
            "keys_in_every_run": sorted(always),
            "keys_not_in_every_run": sorted(ever - always),
        },
        "transitions": {
            "count": len(transitions),
            "identical": sum(1 for t in transitions
                             if not t["new"] and not t["resolved"]),
            "new_total": sum(len(t["new"]) for t in transitions),
            "resolved_total": sum(len(t["resolved"])
                                  for t in transitions),
            "persistent_per_transition": [
                len(t["persistent"]) for t in transitions],
            "flapping_keys": flapping,
            "detail": transitions,
        },
        "timing": {
            "total": _duration_stats([
                (p.get("timing") or {}).get("total_ms", 0.0)
                for p in payloads]),
            "checks": _duration_stats([
                (p.get("timing") or {}).get("checks_ms", 0.0)
                for p in payloads]),
            "record": _duration_stats([
                (p.get("timing") or {}).get("record_ms", 0.0)
                for p in payloads]),
            "steps": {step: _duration_stats(values)
                      for step, values in sorted(step_values.items())},
            "slowest_counts": dict(sorted(slowest_counts.items())),
            "step_errors": dict(sorted(step_errors.items())),
        },
        "acquisition_failures": {
            "per_run": failures_per_run,
            "total": sum(failures_per_run),
            "unknown_by_cause_total": dict(sorted(causes_total.items())),
        },
    }


def measure_duplicate_excess(rows, pending_items=None, *,
                             run_gap_seconds=300) -> dict:
    """同じ (ルール, 対象分類) が理由違いで複数行出る重複超過が、

    所見件数・台帳行数・通知 pending をどれだけ膨らませるかと、
    キー単位へ集約した場合の件数変化を測る。読み取り集計のみで
    集約自体は実装しない (理由の区別が消えるため判断は数字の後)。

    pending_items は orina_notify.pending_findings の戻り値。巡回
    所見は通知側で既にキー単位へまとまっているため、pending 件数
    は集約しても変わらない一方、repeats は重複超過の分だけ
    巡回回数より多くなる。その両方を分けて出す。対象分類は
    分類らしい形だけ残し、生の値は unknown-subject へ寄せる。
    """
    if (isinstance(run_gap_seconds, bool)
            or not isinstance(run_gap_seconds, int)
            or run_gap_seconds <= 0):
        raise ValueError("run_gap_seconds が不正")
    entries = sorted(
        (e for e in (_patrol_row_key(r) for r in rows or ())
         if e is not None),
        key=lambda e: e[0])
    run_keys = []  # 各要素は [(rule_id, subject), ...]
    last_ts = None
    for entry in entries:
        if (not run_keys or (entry[0] - last_ts).total_seconds()
                > run_gap_seconds):
            run_keys.append([])
        run_keys[-1].append((entry[1], entry[2]))
        last_ts = entry[0]

    findings_total = sum(len(keys) for keys in run_keys)
    unique_slots = sum(len(set(keys)) for keys in run_keys)
    excess_total = findings_total - unique_slots
    verdict_before = {"allow": 0, "boundary": 0, "deny": 0}
    verdict_after = {"allow": 0, "boundary": 0, "deny": 0}
    per_key = {}
    for keys in run_keys:
        for rule_id, _subject in keys:
            verdict_before[RULES[rule_id][0]] += 1
        for key in set(keys):
            verdict_after[RULES[key[0]][0]] += 1
        for key in set(keys):
            slot = per_key.setdefault(key, {
                "findings": 0, "runs_present": 0, "max_per_run": 0})
            count = keys.count(key)
            slot["findings"] += count
            slot["runs_present"] += 1
            slot["max_per_run"] = max(slot["max_per_run"], count)
    duplicated = {
        f"{rule_id}|{subject}": {
            **slot,
            "excess": slot["findings"] - slot["runs_present"],
        }
        for (rule_id, subject), slot in sorted(per_key.items())
        if slot["findings"] > slot["runs_present"]
    }

    pending = None
    if pending_items is not None:
        items = [i for i in pending_items if isinstance(i, dict)]
        patrol_keys = set()
        other = 0
        repeats_total = 0
        repeats_by_key = {}
        for item in items:
            repeats = item.get("repeats")
            if (isinstance(repeats, int)
                    and not isinstance(repeats, bool) and repeats > 0):
                repeats_total += repeats
            else:
                repeats = None
            if item.get("action") != ACTION:
                other += 1
                continue
            rule_id = item.get("rule_id")
            if rule_id not in RULES:
                rule_id = "unknown-rule"
            subject = item.get("subject")
            if (not isinstance(subject, str)
                    or not _SAFE_SUBJECT.match(subject)):
                subject = "unknown-subject"
            patrol_keys.add((rule_id, subject))
            name = f"{rule_id}|{subject}"
            if name in duplicated:
                runs_present = duplicated[name]["runs_present"]
                repeats_by_key[name] = {
                    "repeats": repeats,
                    "runs_present": runs_present,
                    "excess_repeats": (
                        repeats - runs_present
                        if repeats is not None else None),
                }
        pending = {
            "pending": len(items),
            # 巡回分はキー単位、SSH集計など巡回以外は1件ずつ残る
            "pending_after_key_aggregation": len(patrol_keys) + other,
            "repeats_total": repeats_total,
            "duplicated_keys": repeats_by_key,
        }
    return {
        "runs": len(run_keys),
        "findings_per_run": [len(keys) for keys in run_keys],
        "unique_keys_per_run": [len(set(keys)) for keys in run_keys],
        "duplicate_excess_per_run": [
            len(keys) - len(set(keys)) for keys in run_keys],
        "findings_total": findings_total,
        "unique_key_slots": unique_slots,
        "duplicate_excess_total": excess_total,
        # 集約後の件数に対する膨らみと、全体に占める超過の割合。
        # 分母が無い (巡回行なし) ときは率を作らず None
        "inflation_ratio": (
            round(findings_total / unique_slots, 3)
            if unique_slots else None),
        "excess_share": (
            round(excess_total / findings_total, 3)
            if findings_total else None),
        "by_verdict_before": verdict_before,
        "by_verdict_after_key_aggregation": verdict_after,
        "duplicated_keys": duplicated,
        "pending": pending,
    }


def measure_apt_updates_step(repeats=30, *, check=None,
                             clock=time.perf_counter) -> dict:
    """apt-updates ステップだけを反復し、所要時間と原因分類を測る。

    既定では check_apt_updates をそのまま回す (apt list の読み取り
    のみで apt update はしない)。apt コマンド自体の所要時間は
    run の差し替えで分けて測り、ステップ全体との差を残り
    (再起動待ち確認・出力解析・一覧の鮮度確認) として出す。
    check を渡した場合はその戻り値だけを使い、コマンド内訳は
    未測定 (None) とする。所見は (ルール, 対象分類, 原因分類)
    のキーだけへ寄せ、要約文や生の値は集計へ持ち込まない。
    例外で落ちた回は型名だけ数えて反復を止めない。
    """
    if (isinstance(repeats, bool) or not isinstance(repeats, int)
            or repeats <= 0):
        raise ValueError("repeats が不正")
    command_ms = []

    def timed_run(cmd, timeout=30):
        started = clock()
        try:
            return _run(cmd, timeout=timeout)
        finally:
            command_ms.append((clock() - started) * 1000)

    if check is None:
        check = lambda: check_apt_updates(run=timed_run)  # noqa: E731
    durations = []
    key_sets = []
    findings_per_run = []
    cause_counts = {}
    rule_counts = {}
    count_values = {}
    errors = {}
    for _ in range(repeats):
        started = clock()
        try:
            findings = list(check() or ())
        except Exception as exc:  # 測定を止めず型名だけ残す
            findings = []
            errors[type(exc).__name__] = (
                errors.get(type(exc).__name__, 0) + 1)
        durations.append((clock() - started) * 1000)
        keys = []
        for finding in findings:
            rule_id = getattr(finding, "rule_id", "")
            if rule_id not in RULES:
                rule_id = "unknown-rule"
            subject = getattr(finding, "subject", "")
            if (not isinstance(subject, str)
                    or not _SAFE_SUBJECT.match(subject)):
                subject = "unknown-subject"
            cause = getattr(finding, "cause", None)
            if cause not in APT_UNKNOWN_CAUSES:
                cause = "none" if not cause else "unclassified"
            keys.append(f"{rule_id}|{subject}|{cause}")
            cause_counts[cause] = cause_counts.get(cause, 0) + 1
            rule_counts[rule_id] = rule_counts.get(rule_id, 0) + 1
            count = getattr(finding, "count", None)
            if isinstance(count, int) and not isinstance(count, bool):
                count_values.setdefault(keys[-1], []).append(count)
        key_sets.append(set(keys))
        findings_per_run.append(len(findings))
    transitions = [
        {"new": sorted(cur - prev), "resolved": sorted(prev - cur),
         "persistent": sorted(prev & cur)}
        for prev, cur in zip(key_sets, key_sets[1:])]
    ever = set().union(*key_sets) if key_sets else set()
    always = set.intersection(*key_sets) if key_sets else set()
    flapping = []
    for key in sorted(ever):
        presence = [key in keys for keys in key_sets]
        if sum(1 for a, b in zip(presence, presence[1:])
               if a != b) >= 2:
            flapping.append(key)
    command_stats = _duration_stats(command_ms) if command_ms else None
    overhead = None
    if len(command_ms) == repeats:
        overhead = _duration_stats([
            max(total - cmd, 0.0)
            for total, cmd in zip(durations, command_ms)])
    return {
        "runs": repeats,
        "duration": _duration_stats(durations),
        "apt_command": command_stats,
        # コマンド合計がステップ合計に占める割合。内訳が測れた
        # ときだけ出し、測れなければ率を作らない
        "apt_command_share": (
            round(sum(command_ms) / sum(durations), 3)
            if command_ms and sum(durations) > 0 else None),
        "overhead": overhead,
        "findings_per_run": findings_per_run,
        "keys_in_every_run": sorted(always),
        "keys_not_in_every_run": sorted(ever - always),
        "flapping_keys": flapping,
        "transitions": {
            "count": len(transitions),
            "identical": sum(1 for t in transitions
                             if not t["new"] and not t["resolved"]),
            "new_total": sum(len(t["new"]) for t in transitions),
            "resolved_total": sum(len(t["resolved"])
                                  for t in transitions),
        },
        "cause_counts": dict(sorted(cause_counts.items())),
        "rule_counts": dict(sorted(rule_counts.items())),
        "count_values": {
            key: {"min": min(values), "max": max(values),
                  "distinct": sorted(set(values))}
            for key, values in sorted(count_values.items())},
        "errors": dict(sorted(errors.items())),
    }


def measure_apt_updates_cpu_split(repeats=30, *, check=None,
                                  wall_clock=time.perf_counter,
                                  self_cpu_clock=time.process_time,
                                  children_cpu_fn=_children_cpu_seconds,
                                  load_fn=ledger.system_load_average) -> dict:
    """apt-updates の所要時間を壁時計・自CPU・子CPUへ分けて測る。

    壁時計 = 自プロセスCPU + 子プロセスCPU (RUSAGE_CHILDREN の
    差分) + 残り、と分解する。残りは apt がCPUを使わずに待った
    時間と、自プロセスが子を待つ間の実行待ちの合計で、この2つは
    この測定では分離できない。子CPUが壁時計のばらつきと一緒に
    動けば apt 自体の仕事、残りだけが動けば待ちが支配的と
    切り分ける。子が複数スレッドで並列に働くと子CPUは壁時計を
    超えうるため、残りは負もそのまま残す。既定では apt list の
    読み取りのみで apt update はしない。所見は原因分類の件数
    だけ数え、要約文や生の値は集計へ持ち込まない。
    """
    if (isinstance(repeats, bool) or not isinstance(repeats, int)
            or repeats <= 0):
        raise ValueError("repeats が不正")
    command_ms = []

    def timed_run(cmd, timeout=30):
        started = wall_clock()
        try:
            return _run(cmd, timeout=timeout)
        finally:
            command_ms.append((wall_clock() - started) * 1000)

    if check is None:
        check = lambda: check_apt_updates(run=timed_run)  # noqa: E731

    def read_children():
        try:
            value = children_cpu_fn()
        except Exception:
            return None
        if value is None:
            return None
        value = float(value)
        return value if value == value and abs(value) != float("inf") \
            else None

    def read_load(errors):
        try:
            value = float(load_fn()[0])
        except Exception as exc:
            errors[type(exc).__name__] = (
                errors.get(type(exc).__name__, 0) + 1)
            return None
        return round(value, 3) if value == value else None

    load_errors = {}
    load_before = read_load(load_errors)
    rows = []
    cause_counts = {}
    findings_per_run = []
    errors = {}
    for index in range(repeats):
        wall_started = wall_clock()
        self_started = self_cpu_clock()
        children_started = read_children()
        try:
            findings = list(check() or ())
        except Exception as exc:  # 測定を止めず型名だけ残す
            findings = []
            errors[type(exc).__name__] = (
                errors.get(type(exc).__name__, 0) + 1)
        children_after = read_children()
        self_ms = max(0.0, self_cpu_clock() - self_started) * 1000
        wall_ms = max(0.0, wall_clock() - wall_started) * 1000
        if children_started is None or children_after is None:
            children_ms = None
            residual_ms = None
        else:
            children_ms = max(
                0.0, children_after - children_started) * 1000
            residual_ms = wall_ms - self_ms - children_ms
        rows.append({
            "run": index, "wall_ms": wall_ms, "self_cpu_ms": self_ms,
            "children_cpu_ms": children_ms,
            "residual_wait_ms": residual_ms})
        findings_per_run.append(len(findings))
        for finding in findings:
            cause = getattr(finding, "cause", None)
            if cause not in APT_UNKNOWN_CAUSES:
                cause = "none" if not cause else "unclassified"
            cause_counts[cause] = cause_counts.get(cause, 0) + 1
    load_after = read_load(load_errors)

    wall_values = [r["wall_ms"] for r in rows]
    self_values = [r["self_cpu_ms"] for r in rows]
    split_rows = [r for r in rows if r["children_cpu_ms"] is not None]
    children_values = [r["children_cpu_ms"] for r in split_rows]
    residual_values = [r["residual_wait_ms"] for r in split_rows]
    split_wall = [r["wall_ms"] for r in split_rows]
    split_self = [r["self_cpu_ms"] for r in split_rows]

    def share(values, totals):
        total = sum(totals)
        return (round(sum(values) / total, 3)
                if values and total > 0 else None)

    def correlation(xs, ys):
        value = _pearson(xs, ys)
        return round(value, 3) if value is not None else None

    def variance_ratio(values, totals):
        if len(values) < 2 or len(values) != len(totals):
            return None
        wall_var = statistics.pvariance(totals)
        if wall_var <= 0:
            return None
        return round(statistics.pvariance(values) / wall_var, 3)

    dominant = {"self_cpu": 0, "children_cpu": 0, "residual_wait": 0}
    for row in split_rows:
        parts = {"self_cpu": row["self_cpu_ms"],
                 "children_cpu": row["children_cpu_ms"],
                 "residual_wait": row["residual_wait_ms"]}
        dominant[max(parts, key=parts.get)] += 1

    return {
        "runs": repeats,
        "split_runs": len(split_rows),
        "load1_before": load_before,
        "load1_after": load_after,
        "load_errors": dict(sorted(load_errors.items())),
        "wall": _duration_stats(wall_values),
        "self_cpu": _duration_stats(self_values),
        "children_cpu": (_duration_stats(children_values)
                         if children_values else None),
        "residual_wait": (_duration_stats(residual_values)
                          if residual_values else None),
        "apt_command_wall": (_duration_stats(command_ms)
                             if command_ms else None),
        # 合計に対する内訳。子CPUが測れた回だけで分母をそろえる
        "share_of_wall_total": {
            "self_cpu": share(split_self, split_wall),
            "children_cpu": share(children_values, split_wall),
            "residual_wait": share(residual_values, split_wall),
        },
        # 壁時計のばらつきに各内訳がどれだけ追随するか。
        # 分散比は共分散を含むため合計は1にならない
        "wall_correlation": {
            "self_cpu": correlation(split_wall, split_self),
            "children_cpu": correlation(split_wall, children_values),
            "residual_wait": correlation(split_wall, residual_values),
        },
        "variance_ratio_to_wall": {
            "self_cpu": variance_ratio(split_self, split_wall),
            "children_cpu": variance_ratio(
                children_values, split_wall),
            "residual_wait": variance_ratio(
                residual_values, split_wall),
        },
        "dominant_component_counts": dominant,
        "top_wall_runs": [
            {"run": r["run"],
             "wall_ms": round(r["wall_ms"], 3),
             "self_cpu_ms": round(r["self_cpu_ms"], 3),
             "children_cpu_ms": (
                 round(r["children_cpu_ms"], 3)
                 if r["children_cpu_ms"] is not None else None),
             "residual_wait_ms": (
                 round(r["residual_wait_ms"], 3)
                 if r["residual_wait_ms"] is not None else None)}
            for r in sorted(rows, key=lambda r: -r["wall_ms"])[:5]],
        "findings_per_run": findings_per_run,
        "cause_counts": dict(sorted(cause_counts.items())),
        "errors": dict(sorted(errors.items())),
    }


def _pearson(xs, ys):
    """Pearson 相関。どちらかが定数なら定義できないので None。"""
    if len(xs) < 3 or len(xs) != len(ys):
        return None
    mean_x = statistics.fmean(xs)
    mean_y = statistics.fmean(ys)
    sxx = sum((x - mean_x) ** 2 for x in xs)
    syy = sum((y - mean_y) ** 2 for y in ys)
    if sxx <= 0 or syy <= 0:
        return None
    sxy = sum((x - mean_x) * (y - mean_y)
              for x, y in zip(xs, ys))
    return sxy / (sxx * syy) ** 0.5


def _ranks(values):
    """同順位を平均順位にした順位列 (Spearman 用)。"""
    order = sorted(range(len(values)), key=lambda i: values[i])
    ranks = [0.0] * len(values)
    i = 0
    while i < len(order):
        j = i
        while (j + 1 < len(order)
               and values[order[j + 1]] == values[order[i]]):
            j += 1
        average = (i + j) / 2 + 1
        for k in range(i, j + 1):
            ranks[order[k]] = average
        i = j + 1
    return ranks


def _detrended(values):
    """回番号への直線回帰の残差。時間傾向と切り分けるため。"""
    n = len(values)
    if n < 3:
        return list(values)
    xs = list(range(n))
    mean_x = statistics.fmean(xs)
    mean_y = statistics.fmean(values)
    sxx = sum((x - mean_x) ** 2 for x in xs)
    slope = (sum((x - mean_x) * (y - mean_y)
                 for x, y in zip(xs, values)) / sxx) if sxx else 0.0
    return [y - (mean_y + slope * (x - mean_x))
            for x, y in zip(xs, values)]


def _load_correlation(loads, durations):
    """負荷と所要時間の相関・回帰・説明できるばらつきの割合。

    r_squared は単回帰で説明できる分散の割合そのもの。ただし
    連続測定では負荷も所要時間も時間傾向を持ちうるため、回番号の
    直線傾向を除いた残差同士の相関も併記し、傾向込みの値と分ける。
    負荷か所要時間が定数なら相関は定義できず None (0 とは書かない)。
    """
    pairs = [(load, ms) for load, ms in zip(loads, durations)
             if load is not None and ms is not None]
    if len(pairs) < 3:
        return {"n": len(pairs), "pearson_r": None,
                "spearman_rho": None, "r_squared": None,
                "slope_ms_per_load": None, "intercept_ms": None,
                "detrended_pearson_r": None,
                "detrended_r_squared": None}
    xs = [p[0] for p in pairs]
    ys = [p[1] for p in pairs]
    r = _pearson(xs, ys)
    rho = _pearson(_ranks(xs), _ranks(ys))
    mean_x = statistics.fmean(xs)
    mean_y = statistics.fmean(ys)
    sxx = sum((x - mean_x) ** 2 for x in xs)
    slope = (sum((x - mean_x) * (y - mean_y)
                 for x, y in zip(xs, ys)) / sxx) if sxx > 0 else None
    detrended_r = _pearson(_detrended(xs), _detrended(ys))
    return {
        "n": len(pairs),
        "pearson_r": round(r, 3) if r is not None else None,
        "spearman_rho": round(rho, 3) if rho is not None else None,
        "r_squared": round(r * r, 3) if r is not None else None,
        "slope_ms_per_load": (round(slope, 3)
                              if slope is not None else None),
        "intercept_ms": (round(mean_y - slope * mean_x, 3)
                         if slope is not None else None),
        "detrended_pearson_r": (round(detrended_r, 3)
                                if detrended_r is not None else None),
        "detrended_r_squared": (round(detrended_r ** 2, 3)
                                if detrended_r is not None else None),
    }


_SAFE_STEP = re.compile(r"[a-z0-9][a-z0-9:_-]{0,63}\Z")


def measure_patrol_load_correlation(repeats=30, *, ledger_path="",
                                    baseline_path="",
                                    patrol_fn=None,
                                    load_fn=ledger.system_load_average) -> dict:
    """ローカル巡回を反復し、負荷と合計所要時間の相関を実測する。

    各回の直前に load average (1/5/15分) を読み、巡回は必ず
    record=False で回す (台帳へ書かない)。主指標は1分負荷と
    合計所要時間の Pearson r・Spearman rho・単回帰の R²
    (負荷で説明できるばらつきの割合) と傾き。ステップ別にも
    同じ相関を出し、どのステップが負荷に引かれるか分ける。
    連続測定は独立標本ではなく、1分負荷は指数移動平均で回を
    またいで自己相関するため、R² は因果の証明ではない。時間
    傾向の混入を見るため回番号との相関と傾向除去後の相関も
    併記する。負荷が読めない回は型名だけ数えて対から外す。
    """
    if (isinstance(repeats, bool) or not isinstance(repeats, int)
            or repeats <= 0):
        raise ValueError("repeats が不正")
    if patrol_fn is None:
        if not ledger_path or not baseline_path:
            raise ValueError(
                "patrol_fn か ledger_path と baseline_path が必要")
        patrol_fn = lambda: patrol(  # noqa: E731
            ledger_path=ledger_path, baseline_path=baseline_path,
            record=False)
    loads = {1: [], 5: [], 15: []}
    loads_after_1 = []
    totals = []
    step_durations = {}
    payloads = []
    errors = {}
    for _ in range(repeats):
        sample = None
        try:
            got = load_fn()
            values = [float(v) for v in got[:3]]
            if len(values) == 3 and all(
                    v == v and abs(v) != float("inf")
                    for v in values):
                sample = values
        except Exception as exc:  # 負荷が読めない回は対から外す
            errors[type(exc).__name__] = (
                errors.get(type(exc).__name__, 0) + 1)
        for window, value in zip((1, 5, 15),
                                 sample or (None, None, None)):
            loads[window].append(value)
        payload = patrol_fn()
        payloads.append(payload)
        timing = payload.get("timing") or {}
        totals.append(timing.get("total_ms"))
        for row in timing.get("steps") or []:
            step = row.get("step", "")
            if not isinstance(step, str) or not _SAFE_STEP.match(step):
                step = "unknown-step"
            step_durations.setdefault(step, []).append(
                row.get("duration_ms"))
        try:
            loads_after_1.append(float(load_fn()[0]))
        except Exception as exc:
            loads_after_1.append(None)
            errors[type(exc).__name__] = (
                errors.get(type(exc).__name__, 0) + 1)
    # ステップが一部の回にしか無い場合は回と対応が取れないため、
    # 全回そろったステップだけ相関を出す
    steps = {}
    for step, values in sorted(step_durations.items()):
        if len(values) == repeats:
            steps[step] = {
                "duration": _duration_stats(
                    [v for v in values if v is not None]),
                "load1_correlation": _load_correlation(
                    loads[1], values),
            }
    index = list(range(repeats))
    load1 = [v for v in loads[1] if v is not None]
    total_values = [v for v in totals if v is not None]
    load1_stats = None
    if load1:
        mean = statistics.fmean(load1)
        stdev = statistics.pstdev(load1)
        load1_stats = {
            "n": len(load1),
            "median": round(statistics.median(load1), 3),
            "min": round(min(load1), 3),
            "max": round(max(load1), 3),
            "mean": round(mean, 3),
            "stdev": round(stdev, 3),
            "cv": round(stdev / mean, 3) if mean > 0 else None,
            "first": round(load1[0], 3),
            "last": round(load1[-1], 3),
        }
    summary = summarize_patrol_runs(payloads)
    return {
        "runs": repeats,
        "record": False,
        "load1_before": load1_stats,
        "load1_after_last": (
            round(loads_after_1[-1], 3)
            if loads_after_1 and loads_after_1[-1] is not None
            else None),
        "total_duration": _duration_stats(total_values),
        "load1_correlation": _load_correlation(loads[1], totals),
        "load5_correlation": _load_correlation(loads[5], totals),
        "load15_correlation": _load_correlation(loads[15], totals),
        "run_index_correlation": {
            "load1": _load_correlation(index, loads[1]),
            "total_ms": _load_correlation(index, totals),
        },
        "steps": steps,
        "findings": {
            "per_run": summary["findings"]["per_run"],
            "verdicts_per_run": summary["findings"][
                "verdicts_per_run"],
            "transitions_identical": summary["transitions"][
                "identical"],
            "flapping_keys": summary["transitions"][
                "flapping_keys"],
            "acquisition_failures_per_run": summary[
                "acquisition_failures"]["per_run"],
            "slowest_counts": summary["timing"]["slowest_counts"],
        },
        "load_errors": dict(sorted(errors.items())),
    }


def measure_patrol_cpu_split(repeats=30, *, ledger_path="",
                             baseline_path="", patrol_fn=None,
                             load_fn=ledger.system_load_average) -> dict:
    """ローカル巡回を反復し、合計のばらつきをCPU / off-CPUへ分ける。

    各回は record=False 固定 (台帳へ書かない)。ステップ壁時計
    合計 = CPU合計 (自+子) + off-CPU合計 (実行待ち・I/O待ち)
    の恒等式を使い、分散を Var(壁) = Var(CPU) + Var(off-CPU)
    + 2Cov(CPU, off-CPU) へ分解して、合計のばらつきのうち
    off-CPU が占める割合 (分散比) と共分散項を出す。合計時間
    に対する割合・壁時計との相関・ステップ別内訳も併記する。
    CPUが読めない回は分解から外し、部分合計で率を作らない。
    off-CPU にはスケジューラ実行待ちと apt 等のI/O・ロック
    待ちが混ざり、この測定では分離できない。
    """
    if (isinstance(repeats, bool) or not isinstance(repeats, int)
            or repeats <= 0):
        raise ValueError("repeats が不正")
    if patrol_fn is None:
        if not ledger_path or not baseline_path:
            raise ValueError(
                "patrol_fn か ledger_path と baseline_path が必要")
        patrol_fn = lambda: patrol(  # noqa: E731
            ledger_path=ledger_path, baseline_path=baseline_path,
            record=False)

    def read_load(errors):
        try:
            value = float(load_fn()[0])
        except Exception as exc:
            errors[type(exc).__name__] = (
                errors.get(type(exc).__name__, 0) + 1)
            return None
        return round(value, 3) if value == value else None

    def num(value):
        if (isinstance(value, bool)
                or not isinstance(value, (int, float))
                or value != value or abs(value) == float("inf")):
            return None
        return float(value)

    load_errors = {}
    load_before = read_load(load_errors)
    rows = []
    payloads = []
    step_rows = {}
    for index in range(repeats):
        payload = patrol_fn()
        payloads.append(payload)
        timing = payload.get("timing") or {}
        steps = timing.get("steps") or []
        wall = cpu = off = None
        durations = [num(r.get("duration_ms")) for r in steps]
        cpus = [num(r.get("cpu_ms")) for r in steps]
        offs = [num(r.get("off_cpu_ms")) for r in steps]
        if steps and all(v is not None for v in durations):
            wall = sum(durations)
            if all(v is not None for v in cpus + offs):
                cpu = sum(cpus)
                off = sum(offs)
        rows.append({
            "run": index, "wall_ms": wall, "cpu_ms": cpu,
            "off_cpu_ms": off,
            "checks_ms": num(timing.get("checks_ms")),
            "total_ms": num(timing.get("total_ms"))})
        for row in steps:
            step = row.get("step", "")
            if not isinstance(step, str) or not _SAFE_STEP.match(step):
                step = "unknown-step"
            step_rows.setdefault(step, []).append({
                "wall_ms": num(row.get("duration_ms")),
                "cpu_ms": num(row.get("cpu_ms")),
                "self_cpu_ms": num(row.get("self_cpu_ms")),
                "children_cpu_ms": num(row.get("children_cpu_ms")),
                "off_cpu_ms": num(row.get("off_cpu_ms"))})
    load_after = read_load(load_errors)

    split = [r for r in rows if r["cpu_ms"] is not None]
    wall_values = [r["wall_ms"] for r in split]
    cpu_values = [r["cpu_ms"] for r in split]
    off_values = [r["off_cpu_ms"] for r in split]

    def share(values, totals):
        total = sum(totals)
        return (round(sum(values) / total, 3)
                if values and total > 0 else None)

    def correlation(xs, ys):
        value = _pearson(xs, ys)
        return round(value, 3) if value is not None else None

    decomposition = None
    if len(split) >= 2:
        wall_var = statistics.pvariance(wall_values)
        if wall_var > 0:
            cpu_var = statistics.pvariance(cpu_values)
            off_var = statistics.pvariance(off_values)
            cov = statistics.covariance(
                cpu_values, off_values) * (len(split) - 1) / len(split)
            decomposition = {
                "wall_variance_ms2": round(wall_var, 3),
                "cpu_variance_ratio": round(cpu_var / wall_var, 3),
                "off_cpu_variance_ratio": round(off_var / wall_var, 3),
                "covariance_term_ratio": round(2 * cov / wall_var, 3),
                "cpu_off_cpu_pearson_r": correlation(
                    cpu_values, off_values),
            }

    steps_out = {}
    for step, entries in sorted(step_rows.items()):
        if len(entries) != repeats:
            continue
        walls = [e["wall_ms"] for e in entries
                 if e["wall_ms"] is not None]
        paired = [e for e in entries if e["cpu_ms"] is not None
                  and e["wall_ms"] is not None]
        steps_out[step] = {
            "wall": _duration_stats(walls),
            "cpu": (_duration_stats([e["cpu_ms"] for e in paired])
                    if paired else None),
            "self_cpu": _duration_stats(
                [e["self_cpu_ms"] for e in entries
                 if e["self_cpu_ms"] is not None]),
            "children_cpu": _duration_stats(
                [e["children_cpu_ms"] for e in entries
                 if e["children_cpu_ms"] is not None]),
            "off_cpu": (_duration_stats(
                [e["off_cpu_ms"] for e in paired]) if paired else None),
            "off_cpu_share_of_wall_total": share(
                [e["off_cpu_ms"] for e in paired],
                [e["wall_ms"] for e in paired]),
            "off_cpu_dominant_runs": sum(
                1 for e in paired if e["off_cpu_ms"] > e["cpu_ms"]),
            "split_runs": len(paired),
        }

    summary = summarize_patrol_runs(payloads)
    return {
        "runs": repeats,
        "record": False,
        "split_runs": len(split),
        "load1_before": load_before,
        "load1_after": load_after,
        "load_errors": dict(sorted(load_errors.items())),
        "steps_wall": _duration_stats(wall_values),
        "cpu": _duration_stats(cpu_values),
        "off_cpu": _duration_stats(off_values),
        "checks_wall": _duration_stats(
            [r["checks_ms"] for r in rows if r["checks_ms"] is not None]),
        "share_of_wall_total": {
            "cpu": share(cpu_values, wall_values),
            "off_cpu": share(off_values, wall_values),
        },
        "wall_correlation": {
            "cpu": correlation(wall_values, cpu_values),
            "off_cpu": correlation(wall_values, off_values),
        },
        "variance_decomposition": decomposition,
        "off_cpu_dominant_runs": sum(
            1 for r in split if r["off_cpu_ms"] > r["cpu_ms"]),
        "top_wall_runs": [
            {"run": r["run"], "wall_ms": round(r["wall_ms"], 3),
             "cpu_ms": round(r["cpu_ms"], 3),
             "off_cpu_ms": round(r["off_cpu_ms"], 3)}
            for r in sorted(split, key=lambda r: -r["wall_ms"])[:5]],
        "steps": steps_out,
        "findings": {
            "per_run": summary["findings"]["per_run"],
            "verdicts_per_run": summary["findings"][
                "verdicts_per_run"],
            "transitions_identical": summary["transitions"][
                "identical"],
            "flapping_keys": summary["transitions"]["flapping_keys"],
            "acquisition_failures_per_run": summary[
                "acquisition_failures"]["per_run"],
            "slowest_counts": summary["timing"]["slowest_counts"],
        },
    }


def _rusage_counts():
    """自プロセスの文脈切替回数 (自発・非自発)。読めなければ None。"""
    try:
        import resource
        usage = resource.getrusage(resource.RUSAGE_SELF)
    except Exception:
        return None
    return (usage.ru_nvcsw, usage.ru_nivcsw)


def _percentile_nearest_rank(values, quantile):
    """最近順位法のパーセンタイル。空なら None。"""
    if not values:
        return None
    ordered = sorted(values)
    rank = max(1, -(-int(quantile * 100) * len(ordered) // 100))
    return round(ordered[min(rank, len(ordered)) - 1], 3)


def measure_fast_step_outliers(repeats=100, *, baseline_path="",
                               secret_paths=(), checks=None,
                               wall_clock=time.perf_counter,
                               cpu_clock=time.process_time,
                               thresholds_ms=(1.0, 5.0, 10.0),
                               between_rounds=None,
                               load_fn=ledger.system_load_average,
                               rusage_fn=_rusage_counts) -> dict:
    """通常0.2ms級ステップの10ms級外れ値の頻度と正体を実測する。

    baseline (ファイル読み取り) と secret-permissions (stat のみ)
    を、対照の noop-control (何もしない) と busy-control
    (固定回数の純Python計算) と同じ回の中で順序を回しながら
    repeats 回測る。各回・各ステップで壁時計とプロセスCPU時間の
    両方を取り、壁時計だけ伸びてCPU時間が伸びなければ
    「ステップが働いた」のではなく実行待ち (スケジューラ競合・
    I/O待ち) で、CPU時間も一緒に伸びればステップ固有の仕事と
    切り分ける。外れ値はしきい値ごとに数え、off-CPU支配
    (壁時計の8割以上がCPU時間で説明できない) / CPU支配 /
    混在へ分ける。同じ回で複数ステップが同時に外れるか
    (独立なら期待できる同時発生数との比較) と、回ごとの
    非自発文脈切替の有無も併記する。所見は件数だけ数え、
    要約文や生の値は集計へ持ち込まない。読み取りのみで
    対処も記録もしない。between_rounds は回の間隔を空ける
    ための呼び出し (巡回ではステップ同士が他の仕事を挟んで
    離れているため、詰めて回すと観測窓が短くなる)。
    """
    if (isinstance(repeats, bool) or not isinstance(repeats, int)
            or repeats <= 0):
        raise ValueError("repeats が不正")
    try:
        raw_thresholds = list(thresholds_ms)
    except TypeError:
        raise ValueError("thresholds_ms が不正") from None
    if (not raw_thresholds or any(
            isinstance(v, bool)
            or not isinstance(v, (int, float))
            or v <= 0 or v != v or abs(v) == float("inf")
            for v in raw_thresholds)):
        raise ValueError("thresholds_ms が不正")
    thresholds = sorted({float(v) for v in raw_thresholds})
    if between_rounds is not None and not callable(between_rounds):
        raise ValueError("between_rounds が不正")
    if checks is None:
        if not baseline_path:
            raise ValueError("checks か baseline_path が必要")

        def busy_control():
            total = 0
            for i in range(3000):
                total += i * i
            return []

        checks = {
            "baseline": lambda: check_baseline(baseline_path),
            "secret-permissions": lambda: check_secret_permissions(
                extra_paths=secret_paths),
            "noop-control": lambda: [],
            "busy-control": busy_control,
        }
    if not isinstance(checks, dict) or not checks:
        raise ValueError("checks が不正")
    names = list(checks)
    for name in names:
        if (not isinstance(name, str) or not _SAFE_STEP.match(name)
                or not callable(checks[name])):
            raise ValueError("checks が不正")
    primary = max(thresholds)

    def read_load(errors):
        try:
            value = float(load_fn()[0])
        except Exception as exc:
            errors[type(exc).__name__] = (
                errors.get(type(exc).__name__, 0) + 1)
            return None
        return round(value, 3) if value == value else None

    def read_rusage():
        try:
            got = rusage_fn()
            if got is None:
                return None
            return (int(got[0]), int(got[1]))
        except Exception:
            return None

    load_errors = {}
    load_before = read_load(load_errors)
    records = {name: [] for name in names}
    findings_per_run = {name: [] for name in names}
    errors = {name: {} for name in names}
    round_switches = []
    pause_calls = 0
    started_all = wall_clock()
    for round_index in range(repeats):
        if round_index and between_rounds is not None:
            between_rounds()
            pause_calls += 1
        shift = round_index % len(names)
        order = names[shift:] + names[:shift]
        switches_before = read_rusage()
        for position, name in enumerate(order):
            wall_started = wall_clock()
            cpu_started = cpu_clock()
            try:
                findings = list(checks[name]() or ())
            except Exception as exc:  # 測定を止めず型名だけ残す
                findings = []
                errors[name][type(exc).__name__] = (
                    errors[name].get(type(exc).__name__, 0) + 1)
            cpu_ms = max(0.0, cpu_clock() - cpu_started) * 1000
            wall_ms = max(0.0, wall_clock() - wall_started) * 1000
            records[name].append({
                "round": round_index,
                "position": position,
                "wall_ms": wall_ms,
                "cpu_ms": cpu_ms,
                "off_cpu_ms": max(wall_ms - cpu_ms, 0.0),
            })
            findings_per_run[name].append(len(findings))
        switches_after = read_rusage()
        if switches_before is None or switches_after is None:
            round_switches.append(None)
        else:
            round_switches.append((
                max(switches_after[0] - switches_before[0], 0),
                max(switches_after[1] - switches_before[1], 0)))
    elapsed_ms = max(0.0, wall_clock() - started_all) * 1000
    load_after = read_load(load_errors)

    def outlier_summary(rows, threshold):
        picked = [r for r in rows if r["wall_ms"] >= threshold]
        classes = {"off_cpu_dominated": 0, "cpu_dominated": 0,
                   "mixed": 0}
        for row in picked:
            if row["off_cpu_ms"] >= 0.8 * row["wall_ms"]:
                classes["off_cpu_dominated"] += 1
            elif row["cpu_ms"] >= 0.8 * row["wall_ms"]:
                classes["cpu_dominated"] += 1
            else:
                classes["mixed"] += 1
        wall_total = sum(r["wall_ms"] for r in picked)
        return {
            "threshold_ms": threshold,
            "count": len(picked),
            "rate": round(len(picked) / len(rows), 3) if rows else None,
            "classes": classes,
            "median_wall_ms": (
                round(statistics.median(
                    [r["wall_ms"] for r in picked]), 3)
                if picked else None),
            "median_cpu_ms": (
                round(statistics.median(
                    [r["cpu_ms"] for r in picked]), 3)
                if picked else None),
            "median_off_cpu_ms": (
                round(statistics.median(
                    [r["off_cpu_ms"] for r in picked]), 3)
                if picked else None),
            "off_cpu_share": (
                round(sum(r["off_cpu_ms"] for r in picked)
                      / wall_total, 3) if wall_total > 0 else None),
            "by_position": {
                str(position): sum(
                    1 for r in picked if r["position"] == position)
                for position in range(len(names))},
            "rounds": [r["round"] for r in picked],
        }

    steps = {}
    for name in names:
        rows = records[name]
        wall_values = [r["wall_ms"] for r in rows]
        cpu_values = [r["cpu_ms"] for r in rows]
        steps[name] = {
            "wall": _duration_stats(wall_values),
            "cpu": _duration_stats(cpu_values),
            "off_cpu": _duration_stats(
                [r["off_cpu_ms"] for r in rows]),
            "wall_percentiles_ms": {
                "p90": _percentile_nearest_rank(wall_values, 0.90),
                "p95": _percentile_nearest_rank(wall_values, 0.95),
                "p99": _percentile_nearest_rank(wall_values, 0.99),
            },
            "outliers": [outlier_summary(rows, t) for t in thresholds],
            "top_wall": [
                {"round": r["round"], "position": r["position"],
                 "wall_ms": round(r["wall_ms"], 3),
                 "cpu_ms": round(r["cpu_ms"], 3),
                 "off_cpu_ms": round(r["off_cpu_ms"], 3)}
                for r in sorted(rows, key=lambda r: -r["wall_ms"])[:5]],
            "findings_per_run": findings_per_run[name],
            "errors": dict(sorted(errors[name].items())),
        }

    pairs = {}
    for i, first in enumerate(names):
        for second in names[i + 1:]:
            first_rows = {r["round"]: r for r in records[first]}
            second_rows = {r["round"]: r for r in records[second]}
            joint = []
            for threshold in thresholds:
                first_out = {r for r, row in first_rows.items()
                             if row["wall_ms"] >= threshold}
                second_out = {r for r, row in second_rows.items()
                              if row["wall_ms"] >= threshold}
                joint.append({
                    "threshold_ms": threshold,
                    "both": len(first_out & second_out),
                    "first_only": len(first_out - second_out),
                    "second_only": len(second_out - first_out),
                    "neither": repeats - len(first_out | second_out),
                    # 独立に起きるなら同時発生はこの件数程度
                    "expected_both_if_independent": round(
                        len(first_out) * len(second_out) / repeats, 3),
                })
            wall_r = _pearson(
                [first_rows[r]["wall_ms"] for r in range(repeats)],
                [second_rows[r]["wall_ms"] for r in range(repeats)])
            off_r = _pearson(
                [first_rows[r]["off_cpu_ms"] for r in range(repeats)],
                [second_rows[r]["off_cpu_ms"] for r in range(repeats)])
            pairs[f"{first}|{second}"] = {
                "joint_outliers": joint,
                "wall_pearson_r": (
                    round(wall_r, 3) if wall_r is not None else None),
                "off_cpu_pearson_r": (
                    round(off_r, 3) if off_r is not None else None),
            }

    outlier_rounds = {
        r["round"] for rows in records.values() for r in rows
        if r["wall_ms"] >= primary}
    measured_switches = [s for s in round_switches if s is not None]

    def switch_summary(round_set):
        picked = [round_switches[r] for r in sorted(round_set)
                  if round_switches[r] is not None]
        return {
            "rounds": len(round_set),
            "rounds_measured": len(picked),
            "rounds_with_involuntary": sum(
                1 for s in picked if s[1] > 0),
            "involuntary_total": sum(s[1] for s in picked),
        }

    return {
        "runs": repeats,
        "primary_threshold_ms": primary,
        "thresholds_ms": thresholds,
        "elapsed_ms": round(elapsed_ms, 3),
        "pause_calls": pause_calls,
        "load1_before": load_before,
        "load1_after": load_after,
        "load_errors": dict(sorted(load_errors.items())),
        "steps": steps,
        "pairs": pairs,
        "context_switches": {
            "rounds_measured": len(measured_switches),
            "voluntary_total": sum(s[0] for s in measured_switches),
            "involuntary_total": sum(s[1] for s in measured_switches),
            "rounds_with_involuntary": sum(
                1 for s in measured_switches if s[1] > 0),
            "primary_outlier_rounds": switch_summary(outlier_rounds),
            "non_outlier_rounds": switch_summary(
                set(range(repeats)) - outlier_rounds),
        },
    }


def measure_listening_sshd_outliers(
        repeats=100, *, run=_run,
        config_paths=("/etc/ssh/sshd_config",), read=None,
        wall_clock=time.perf_counter, cpu_clock=time.process_time,
        children_cpu_fn=_children_cpu_seconds,
        thresholds_ms=None, between_rounds=None,
        load_fn=ledger.system_load_average) -> dict:
    """listening・local-sshd の外れ値頻度と支配内訳を実測する。

    listening は ss サブプロセス (run の呼び出し) と残り
    (出力解析・所見生成) に、local-sshd は設定ファイル読み取り
    (read の呼び出し) と残り (解析・所見生成) に分けて測る。
    あわせて壁時計を自CPU・子CPU (RUSAGE_CHILDREN 差分)・
    off-CPU (壁時計−自−子) へ分けるため、ss の待ちが子プロセス
    自体の仕事か、子も含めた実行待ち・I/O待ちかも切り分けられる。
    2ステップは同じ回の中で順序を回しながら repeats 回測り、
    外れ値はステップごとのしきい値で数えて内訳支配 / 残り支配 /
    混在へ分類する。分散分解 Var(合計)=Var(内訳)+Var(残り)
    +2Cov で、ばらつきのどちらが支配的かも出す。所見はルールと
    件数だけ数え、ポート・設定値・生の出力は集計へ持ち込まない。
    読み取りのみで対処も記録もしない。
    """
    if (isinstance(repeats, bool) or not isinstance(repeats, int)
            or repeats <= 0):
        raise ValueError("repeats が不正")
    if not callable(run):
        raise ValueError("run が不正")
    if read is not None and not callable(read):
        raise ValueError("read が不正")
    try:
        paths = tuple(config_paths)
    except TypeError:
        raise ValueError("config_paths が不正") from None
    if not paths or any(not isinstance(p, str) or not p
                         for p in paths):
        raise ValueError("config_paths が不正")
    if between_rounds is not None and not callable(between_rounds):
        raise ValueError("between_rounds が不正")
    if thresholds_ms is None:
        thresholds_ms = {"listening": (10.0, 20.0, 50.0),
                         "local-sshd": (1.0, 5.0, 10.0)}
    if not isinstance(thresholds_ms, dict) or set(thresholds_ms) != {
            "listening", "local-sshd"}:
        raise ValueError("thresholds_ms が不正")
    thresholds = {}
    for name, values in thresholds_ms.items():
        try:
            raw = list(values)
        except TypeError:
            raise ValueError("thresholds_ms が不正") from None
        if (not raw or any(
                isinstance(v, bool)
                or not isinstance(v, (int, float))
                or v <= 0 or v != v or abs(v) == float("inf")
                for v in raw)):
            raise ValueError("thresholds_ms が不正")
        thresholds[name] = sorted({float(v) for v in raw})

    # 既定読みは巡回本体と同じガード付き読みを使う。素の open
    # だと設定先が FIFO へ差し替えられたとき書き手待ちで計測が
    # 戻らない (合成で3秒戻らないことを実測)。通常ファイルで
    # なければ OSError となり「確認できない」所見になる
    base_read = _read_sshd_config_text if read is None else read

    component_names = {"listening": "ss_subprocess",
                       "local-sshd": "file_read"}
    names = ["listening", "local-sshd"]

    def read_load(errors):
        try:
            value = float(load_fn()[0])
        except Exception as exc:
            errors[type(exc).__name__] = (
                errors.get(type(exc).__name__, 0) + 1)
            return None
        return round(value, 3) if value == value else None

    def read_children():
        try:
            value = children_cpu_fn()
            return None if value is None else float(value)
        except Exception:
            return None

    load_errors = {}
    load_before = read_load(load_errors)
    records = {name: [] for name in names}
    findings_per_run = {name: [] for name in names}
    rule_counts = {name: {} for name in names}
    errors = {name: {} for name in names}
    pause_calls = 0
    started_all = wall_clock()
    for round_index in range(repeats):
        if round_index and between_rounds is not None:
            between_rounds()
            pause_calls += 1
        order = names if round_index % 2 == 0 else names[::-1]
        for position, name in enumerate(order):
            component = {"ms": 0.0, "calls": 0}

            def timed_run(cmd, timeout=30):
                started = wall_clock()
                try:
                    return run(cmd, timeout=timeout)
                finally:
                    component["ms"] += max(
                        0.0, wall_clock() - started) * 1000
                    component["calls"] += 1

            def timed_read(path):
                started = wall_clock()
                try:
                    return base_read(path)
                finally:
                    component["ms"] += max(
                        0.0, wall_clock() - started) * 1000
                    component["calls"] += 1

            wall_started = wall_clock()
            cpu_started = cpu_clock()
            children_started = read_children()
            try:
                if name == "listening":
                    findings = list(check_listening(run=timed_run)
                                    or ())
                else:
                    findings = list(check_local_sshd(
                        config_paths=paths, read=timed_read) or ())
            except Exception as exc:  # 測定を止めず型名だけ残す
                findings = []
                errors[name][type(exc).__name__] = (
                    errors[name].get(type(exc).__name__, 0) + 1)
            children_after = read_children()
            self_cpu_ms = max(0.0, cpu_clock() - cpu_started) * 1000
            wall_ms = max(0.0, wall_clock() - wall_started) * 1000
            if children_started is None or children_after is None:
                children_ms = None
                off_cpu_ms = None
            else:
                children_ms = max(
                    0.0, children_after - children_started) * 1000
                off_cpu_ms = max(
                    wall_ms - self_cpu_ms - children_ms, 0.0)
            component_ms = min(component["ms"], wall_ms)
            records[name].append({
                "round": round_index,
                "position": position,
                "wall_ms": wall_ms,
                "self_cpu_ms": self_cpu_ms,
                "children_cpu_ms": children_ms,
                "off_cpu_ms": off_cpu_ms,
                "component_ms": component_ms,
                "component_calls": component["calls"],
                "remainder_ms": max(wall_ms - component_ms, 0.0),
            })
            findings_per_run[name].append(len(findings))
            for finding in findings:
                rule = getattr(finding, "rule_id", "unknown")
                if not isinstance(rule, str) or not rule:
                    rule = "unknown"
                rule_counts[name][rule] = (
                    rule_counts[name].get(rule, 0) + 1)
    elapsed_ms = max(0.0, wall_clock() - started_all) * 1000
    load_after = read_load(load_errors)

    def variance_decomposition(rows, first_key, second_key):
        pairs = [(r[first_key], r[second_key]) for r in rows
                 if r[first_key] is not None
                 and r[second_key] is not None]
        if not pairs:
            return None
        totals = [a + b for a, b in pairs]
        var_total = statistics.pvariance(totals)
        var_first = statistics.pvariance([a for a, _ in pairs])
        var_second = statistics.pvariance([b for _, b in pairs])
        if var_total <= 0:
            return {"n": len(pairs), "total_variance_ms2": 0.0,
                    "first_variance_ratio": None,
                    "second_variance_ratio": None,
                    "covariance_term_ratio": None}
        return {
            "n": len(pairs),
            "total_variance_ms2": round(var_total, 3),
            "first_variance_ratio": round(var_first / var_total, 3),
            "second_variance_ratio": round(
                var_second / var_total, 3),
            "covariance_term_ratio": round(
                (var_total - var_first - var_second) / var_total, 3),
        }

    def outlier_summary(rows, threshold):
        picked = [r for r in rows if r["wall_ms"] >= threshold]
        classes = {"component_dominated": 0,
                   "remainder_dominated": 0, "mixed": 0}
        for row in picked:
            if row["component_ms"] >= 0.8 * row["wall_ms"]:
                classes["component_dominated"] += 1
            elif row["remainder_ms"] >= 0.8 * row["wall_ms"]:
                classes["remainder_dominated"] += 1
            else:
                classes["mixed"] += 1
        wall_total = sum(r["wall_ms"] for r in picked)
        off_rows = [r for r in picked
                    if r["off_cpu_ms"] is not None]
        return {
            "threshold_ms": threshold,
            "count": len(picked),
            "rate": round(len(picked) / len(rows), 3) if rows else None,
            "classes": classes,
            "median_wall_ms": (
                round(statistics.median(
                    [r["wall_ms"] for r in picked]), 3)
                if picked else None),
            "median_component_ms": (
                round(statistics.median(
                    [r["component_ms"] for r in picked]), 3)
                if picked else None),
            "median_remainder_ms": (
                round(statistics.median(
                    [r["remainder_ms"] for r in picked]), 3)
                if picked else None),
            "component_share": (
                round(sum(r["component_ms"] for r in picked)
                      / wall_total, 3) if wall_total > 0 else None),
            "off_cpu_dominated": sum(
                1 for r in off_rows
                if r["off_cpu_ms"] >= 0.8 * r["wall_ms"]),
            "off_cpu_measured": len(off_rows),
            "rounds": [r["round"] for r in picked],
        }

    steps = {}
    for name in names:
        rows = records[name]
        wall_values = [r["wall_ms"] for r in rows]
        component_values = [r["component_ms"] for r in rows]
        shares = [r["component_ms"] / r["wall_ms"]
                  for r in rows if r["wall_ms"] > 0]
        steps[name] = {
            "component": component_names[name],
            "wall": _duration_stats(wall_values),
            "self_cpu": _duration_stats(
                [r["self_cpu_ms"] for r in rows]),
            "children_cpu": _duration_stats(
                [r["children_cpu_ms"] for r in rows
                 if r["children_cpu_ms"] is not None]),
            "children_cpu_measured": sum(
                1 for r in rows if r["children_cpu_ms"] is not None),
            "off_cpu": _duration_stats(
                [r["off_cpu_ms"] for r in rows
                 if r["off_cpu_ms"] is not None]),
            "component_duration": _duration_stats(component_values),
            "remainder": _duration_stats(
                [r["remainder_ms"] for r in rows]),
            "component_share_of_wall": (
                {"median": round(statistics.median(shares), 3),
                 "total": round(
                     sum(component_values) / sum(wall_values), 3)
                 if sum(wall_values) > 0 else None}
                if shares else None),
            "component_calls_per_run": sorted(
                {r["component_calls"] for r in rows}),
            "wall_percentiles_ms": {
                "p90": _percentile_nearest_rank(wall_values, 0.90),
                "p95": _percentile_nearest_rank(wall_values, 0.95),
                "p99": _percentile_nearest_rank(wall_values, 0.99),
            },
            "outliers": [outlier_summary(rows, t)
                         for t in thresholds[name]],
            "variance_decomposition": {
                "component_vs_remainder": variance_decomposition(
                    rows, "component_ms", "remainder_ms"),
            },
            "top_wall": [
                {"round": r["round"], "position": r["position"],
                 "wall_ms": round(r["wall_ms"], 3),
                 "component_ms": round(r["component_ms"], 3),
                 "remainder_ms": round(r["remainder_ms"], 3),
                 "self_cpu_ms": round(r["self_cpu_ms"], 3),
                 "children_cpu_ms": (
                     round(r["children_cpu_ms"], 3)
                     if r["children_cpu_ms"] is not None else None),
                 "off_cpu_ms": (
                     round(r["off_cpu_ms"], 3)
                     if r["off_cpu_ms"] is not None else None)}
                for r in sorted(rows, key=lambda r: -r["wall_ms"])[:5]],
            "findings_per_run": findings_per_run[name],
            "rule_counts": dict(sorted(rule_counts[name].items())),
            "errors": dict(sorted(errors[name].items())),
        }
    return {
        "runs": repeats,
        "elapsed_ms": round(elapsed_ms, 3),
        "pause_calls": pause_calls,
        "load1_before": load_before,
        "load1_after": load_after,
        "load_errors": dict(sorted(load_errors.items())),
        "steps": steps,
    }


def measure_ledger_verify_cpu_split(
        repeats=100, *, ledger_path="", scaling_sizes=None,
        scaling_repeats=20, check=None,
        wall_clock=time.perf_counter, cpu_clock=time.process_time,
        thresholds_ms=(10.0, 20.0, 50.0), between_rounds=None,
        load_fn=ledger.system_load_average) -> dict:
    """ledger 検証ステップの壁時計をCPU時間と待ちへ分けて実測する。

    現行台帳 (ledger_path、読み取りのみ) を repeats 回
    check_ledger し、各回で壁時計と自プロセスCPU時間を取って
    off-CPU (壁時計−CPU、実行待ち・I/O待ち) を出す。検証は
    子プロセスを使わないため子CPUは測らない。off-CPU は
    切り捨てず生の差で持つ (CPU時間が壁時計を僅かに超える回は
    負になりうる) ため、平均でも分散分解でも
    壁時計=CPU+off-CPU がそのまま成り立つ。

    あわせて行数スケーリングの傾きの内訳を出す。合成台帳
    (巡回所見と同形、実台帳には触れない) を scaling_sizes の
    各行数で scaling_repeats 回ずつ、負荷の時間変化が特定の
    行数へ寄らないよう回ごとに順序を回しながら測り、行数への
    直線回帰の傾きを壁時計・CPU・off-CPU の3本に分ける。
    平均ベースの傾きは線形性から
    傾き(壁)=傾き(CPU)+傾き(off-CPU) が厳密に成り立ち、
    傾きの何割が仕事で何割が待ちかを読める。中央値ベースも
    併記するが、中央値同士は足し算が厳密には成り立たない。
    scaling_sizes 省略時は現行行数の 0・1・2・5・10・20倍。

    所見は件数だけ数え、台帳の中身・パスは集計へ持ち込まない。
    現行台帳が検証を通らなければ、走査が途中で止まって
    全行検証の時間を測れないため測定せず止める。
    読み取りのみで対処も記録もしない。
    """
    if (isinstance(repeats, bool) or not isinstance(repeats, int)
            or repeats <= 0):
        raise ValueError("repeats が不正")
    if (isinstance(scaling_repeats, bool)
            or not isinstance(scaling_repeats, int)
            or scaling_repeats <= 0):
        raise ValueError("scaling_repeats が不正")
    if not isinstance(ledger_path, str) or not ledger_path:
        raise ValueError("ledger_path が不正")
    if check is not None and not callable(check):
        raise ValueError("check が不正")
    if between_rounds is not None and not callable(between_rounds):
        raise ValueError("between_rounds が不正")
    try:
        raw_thresholds = list(thresholds_ms)
    except TypeError:
        raise ValueError("thresholds_ms が不正") from None
    if (not raw_thresholds or any(
            isinstance(v, bool)
            or not isinstance(v, (int, float))
            or v <= 0 or v != v or abs(v) == float("inf")
            for v in raw_thresholds)):
        raise ValueError("thresholds_ms が不正")
    thresholds = sorted({float(v) for v in raw_thresholds})
    if scaling_sizes is not None:
        try:
            scaling_sizes = tuple(scaling_sizes)
        except TypeError:
            raise ValueError("scaling_sizes が不正") from None
        if (not scaling_sizes or any(
                type(n) is not int or n < 0
                for n in scaling_sizes)
                or len(set(scaling_sizes)) != len(scaling_sizes)):
            raise ValueError("scaling_sizes が不正")

    payload = ledger.verify(ledger_path)
    if not payload["ok"]:
        raise ValueError("現行台帳が検証を通らない")
    current_rows = payload["rows"]
    if scaling_sizes is None:
        scaling_sizes = tuple(dict.fromkeys(
            current_rows * factor
            for factor in (0, 1, 2, 5, 10, 20)))
    run_check = check if check is not None else check_ledger

    def read_load(errors):
        try:
            value = float(load_fn()[0])
        except Exception as exc:
            errors[type(exc).__name__] = (
                errors.get(type(exc).__name__, 0) + 1)
            return None
        return round(value, 3) if value == value else None

    def timed(path):
        wall_started = wall_clock()
        cpu_started = cpu_clock()
        findings = []
        error = None
        try:
            findings = list(run_check(path) or ())
        except Exception as exc:  # 測定を止めず型名だけ残す
            error = type(exc).__name__
        cpu_ms = max(0.0, cpu_clock() - cpu_started) * 1000
        wall_ms = max(0.0, wall_clock() - wall_started) * 1000
        return {"wall_ms": wall_ms, "cpu_ms": cpu_ms,
                "off_cpu_ms": wall_ms - cpu_ms,
                "findings": len(findings), "error": error}

    def regression(points):
        """(行数, ms) の列への直線回帰。点が2未満なら None。"""
        if len(points) < 2:
            return None
        mean_x = statistics.fmean(x for x, _ in points)
        mean_y = statistics.fmean(y for _, y in points)
        denom = sum((x - mean_x) ** 2 for x, _ in points)
        if not denom:
            return None
        slope = (sum((x - mean_x) * (y - mean_y)
                     for x, y in points) / denom)
        return {"slope_ms_per_row": round(slope, 6),
                "intercept_ms": round(mean_y - slope * mean_x, 3)}

    def slope_breakdown(size_rows, stat_key):
        fits = {}
        for part in ("wall", "cpu", "off_cpu"):
            fits[part] = regression([
                (r["rows"], r[part][stat_key]) for r in size_rows])
        wall_fit = fits["wall"]
        shares = {"cpu": None, "off_cpu": None}
        residual = None
        if (wall_fit is not None and fits["cpu"] is not None
                and fits["off_cpu"] is not None):
            wall_slope = wall_fit["slope_ms_per_row"]
            residual = round(
                wall_slope - fits["cpu"]["slope_ms_per_row"]
                - fits["off_cpu"]["slope_ms_per_row"], 6)
            if wall_slope:
                shares = {
                    "cpu": round(
                        fits["cpu"]["slope_ms_per_row"]
                        / wall_slope, 3),
                    "off_cpu": round(
                        fits["off_cpu"]["slope_ms_per_row"]
                        / wall_slope, 3),
                }
        return {"fits": fits, "slope_shares": shares,
                "slope_sum_residual_ms_per_row": residual}

    load_errors = {}
    load_before = read_load(load_errors)
    pause_calls = 0
    started_all = wall_clock()

    records = []
    errors = {}
    for round_index in range(repeats):
        if round_index and between_rounds is not None:
            between_rounds()
            pause_calls += 1
        row = timed(ledger_path)
        row["round"] = round_index
        if row["error"]:
            errors[row["error"]] = errors.get(row["error"], 0) + 1
        records.append(row)

    size_records = {size: [] for size in scaling_sizes}
    size_errors = {size: {} for size in scaling_sizes}
    size_bytes = {}
    with tempfile.TemporaryDirectory() as tmp:
        paths = {}
        for size in scaling_sizes:
            path = os.path.join(tmp, f"synthetic-{size}.jsonl")
            _write_synthetic_ledger(path, size)
            got = ledger.verify(path)
            if not got["ok"] or got["rows"] != size:
                raise ValueError("合成台帳が検証を通らない")
            paths[size] = path
            size_bytes[size] = os.path.getsize(path)
        for round_index in range(scaling_repeats):
            shift = round_index % len(scaling_sizes)
            order = (scaling_sizes[shift:]
                     + scaling_sizes[:shift])
            for size in order:
                row = timed(paths[size])
                row["round"] = round_index
                if row["error"]:
                    bucket = size_errors[size]
                    bucket[row["error"]] = (
                        bucket.get(row["error"], 0) + 1)
                if row["findings"]:
                    raise ValueError("合成台帳が検証を通らない")
                size_records[size].append(row)
    elapsed_ms = max(0.0, wall_clock() - started_all) * 1000
    load_after = read_load(load_errors)

    wall_values = [r["wall_ms"] for r in records]
    cpu_values = [r["cpu_ms"] for r in records]
    off_values = [r["off_cpu_ms"] for r in records]
    wall_total = sum(wall_values)
    var_wall = statistics.pvariance(wall_values)
    var_cpu = statistics.pvariance(cpu_values)
    var_off = statistics.pvariance(off_values)
    if var_wall > 0:
        variance_decomposition = {
            "total_variance_ms2": round(var_wall, 3),
            "cpu_variance_ratio": round(var_cpu / var_wall, 3),
            "off_cpu_variance_ratio": round(var_off / var_wall, 3),
            "covariance_term_ratio": round(
                (var_wall - var_cpu - var_off) / var_wall, 3),
        }
    else:
        variance_decomposition = {
            "total_variance_ms2": 0.0, "cpu_variance_ratio": None,
            "off_cpu_variance_ratio": None,
            "covariance_term_ratio": None}
    wall_cpu_r = _pearson(wall_values, cpu_values)
    wall_off_r = _pearson(wall_values, off_values)
    cpu_shares = [r["cpu_ms"] / r["wall_ms"] for r in records
                  if r["wall_ms"] > 0]

    def outlier_summary(threshold):
        picked = [r for r in records if r["wall_ms"] >= threshold]
        classes = {"cpu_dominated": 0, "off_cpu_dominated": 0,
                   "mixed": 0}
        for row in picked:
            if row["cpu_ms"] >= 0.8 * row["wall_ms"]:
                classes["cpu_dominated"] += 1
            elif row["off_cpu_ms"] >= 0.8 * row["wall_ms"]:
                classes["off_cpu_dominated"] += 1
            else:
                classes["mixed"] += 1
        picked_wall = sum(r["wall_ms"] for r in picked)
        return {
            "threshold_ms": threshold,
            "count": len(picked),
            "rate": round(len(picked) / len(records), 3),
            "classes": classes,
            "median_wall_ms": (
                round(statistics.median(
                    [r["wall_ms"] for r in picked]), 3)
                if picked else None),
            "median_cpu_ms": (
                round(statistics.median(
                    [r["cpu_ms"] for r in picked]), 3)
                if picked else None),
            "median_off_cpu_ms": (
                round(statistics.median(
                    [r["off_cpu_ms"] for r in picked]), 3)
                if picked else None),
            "off_cpu_share": (
                round(sum(r["off_cpu_ms"] for r in picked)
                      / picked_wall, 3) if picked_wall > 0 else None),
            "rounds": [r["round"] for r in picked],
        }

    size_rows = []
    for size in scaling_sizes:
        rows = size_records[size]
        size_rows.append({
            "rows": size,
            "bytes": size_bytes[size],
            "repeats": scaling_repeats,
            "wall": _duration_stats([r["wall_ms"] for r in rows]),
            "cpu": _duration_stats([r["cpu_ms"] for r in rows]),
            "off_cpu": _duration_stats(
                [r["off_cpu_ms"] for r in rows]),
            "median_us_per_row": {
                part: (round(
                    statistics.median(
                        [r[f"{part}_ms"] for r in rows])
                    * 1000 / size, 1) if size else None)
                for part in ("wall", "cpu", "off_cpu")},
            "errors": dict(sorted(size_errors[size].items())),
        })

    return {
        "runs": repeats,
        "current_rows": current_rows,
        "current_bytes": (os.path.getsize(ledger_path)
                          if os.path.exists(ledger_path) else 0),
        "elapsed_ms": round(elapsed_ms, 3),
        "pause_calls": pause_calls,
        "load1_before": load_before,
        "load1_after": load_after,
        "load_errors": dict(sorted(load_errors.items())),
        "wall": _duration_stats(wall_values),
        "cpu": _duration_stats(cpu_values),
        "off_cpu": _duration_stats(off_values),
        "wall_percentiles_ms": {
            "p90": _percentile_nearest_rank(wall_values, 0.90),
            "p95": _percentile_nearest_rank(wall_values, 0.95),
            "p99": _percentile_nearest_rank(wall_values, 0.99),
        },
        "cpu_share_of_wall": (
            {"median": round(statistics.median(cpu_shares), 3),
             "total": (round(sum(cpu_values) / wall_total, 3)
                       if wall_total > 0 else None)}
            if cpu_shares else None),
        "off_cpu_share_of_wall_total": (
            round(sum(off_values) / wall_total, 3)
            if wall_total > 0 else None),
        "dominant_runs": {
            "cpu": sum(1 for r in records
                       if r["cpu_ms"] > r["off_cpu_ms"]),
            "off_cpu": sum(1 for r in records
                           if r["off_cpu_ms"] > r["cpu_ms"]),
            "cpu_at_least_80pct_wall": sum(
                1 for r in records
                if r["cpu_ms"] >= 0.8 * r["wall_ms"]),
            "off_cpu_at_least_80pct_wall": sum(
                1 for r in records
                if r["off_cpu_ms"] >= 0.8 * r["wall_ms"]),
        },
        "variance_decomposition": variance_decomposition,
        "wall_cpu_pearson_r": (
            round(wall_cpu_r, 3) if wall_cpu_r is not None else None),
        "wall_off_cpu_pearson_r": (
            round(wall_off_r, 3) if wall_off_r is not None else None),
        "outliers": [outlier_summary(t) for t in thresholds],
        "top_wall": [
            {"round": r["round"],
             "wall_ms": round(r["wall_ms"], 3),
             "cpu_ms": round(r["cpu_ms"], 3),
             "off_cpu_ms": round(r["off_cpu_ms"], 3)}
            for r in sorted(records, key=lambda r: -r["wall_ms"])[:5]],
        "findings_per_run": sorted({r["findings"] for r in records}),
        "errors": dict(sorted(errors.items())),
        "scaling": {
            "synthetic": True,
            "repeats": scaling_repeats,
            "sizes": size_rows,
            "slope_breakdown_mean": slope_breakdown(
                size_rows, "mean_ms"),
            "slope_breakdown_median": slope_breakdown(
                size_rows, "median_ms"),
        },
    }


def measure_ledger_append_cpu_split(
        sizes=(0, 58, 116, 290, 580, 1160), repeats=20, *,
        append_one=None, wall_clock=time.perf_counter,
        cpu_clock=time.process_time, between_rounds=None,
        load_fn=ledger.system_load_average) -> dict:
    """ledger 追記1件の壁時計をCPUと off-CPU へ分けて実測する。

    合成台帳 (巡回所見と同形、実台帳には触れない) を各行数で
    用意し、毎回同じ行数へ戻して (コピーは計測の外) から巡回
    記録と同じ形で1件 ledger.append する。append は全行走査
    (prev_hash 確認) と書き込み・fsync を含むため、壁時計と
    自プロセスCPU時間を取り、off-CPU = 壁時計−CPU (生の差、
    切り捨てなし) を出す。fsync 待ち・ファイルI/O待ち・
    スケジューラ実行待ちはいずれも off-CPU 側に入り、この
    測定では互いに分離できない。負荷の時間変化が特定の行数へ
    寄らないよう回ごとに順序を回す。

    行数への直線回帰の傾きを壁・CPU・off-CPU の3本へ割る。
    平均ベースは線形性から傾き(壁)=傾き(CPU)+傾き(off-CPU)
    と切片の和が厳密に成り立つ。中央値ベースも併記するが
    足し算は厳密には成り立たない。0行の実測は走査なしの
    固定費 (書き込み・fsync・ロック等) の目安として別に出す。

    合成台帳が検証を通らなければ測定せず止める。最後の追記後
    も検証を通ることを確かめる (append_one 差し替え時は
    呼び出し側の責務として検証を省く)。パス・中身は集計へ
    持ち込まない。対処・記録は合成台帳の外では行わない。
    """
    try:
        sizes = tuple(sizes)
    except TypeError:
        raise ValueError("sizes が不正") from None
    if (not sizes or any(type(n) is not int or n < 0 for n in sizes)
            or len(set(sizes)) != len(sizes)):
        raise ValueError("sizes が不正")
    if (isinstance(repeats, bool) or not isinstance(repeats, int)
            or repeats <= 0):
        raise ValueError("repeats が不正")
    if append_one is not None and not callable(append_one):
        raise ValueError("append_one が不正")
    if between_rounds is not None and not callable(between_rounds):
        raise ValueError("between_rounds が不正")

    verdict, quote = RULES["R-ORINA-SSH-PASSWORD"]
    decision = policy.Decision(
        verdict, "R-ORINA-SSH-PASSWORD", quote,
        "SSHのパスワード認証が有効になっている")
    canonical = hashlib.sha256(
        b"R-ORINA-SSH-PASSWORD|sshd").hexdigest()

    def real_append(path):
        ledger.append(
            path, tier="light", source=SOURCE, actor=ACTOR,
            action=ACTION, decision=decision, input_text=canonical,
            target=canonical[:16], result="observed",
            policy_version=policy.POLICY_VERSION,
            detail={"count": 1, "subject": "sshd"})

    run_append = append_one if append_one is not None else real_append

    def read_load(errors):
        try:
            value = float(load_fn()[0])
        except Exception as exc:
            errors[type(exc).__name__] = (
                errors.get(type(exc).__name__, 0) + 1)
            return None
        return round(value, 3) if value == value else None

    def regression(points):
        if len(points) < 2:
            return None
        mean_x = statistics.fmean(x for x, _ in points)
        mean_y = statistics.fmean(y for _, y in points)
        denom = sum((x - mean_x) ** 2 for x, _ in points)
        if not denom:
            return None
        slope = (sum((x - mean_x) * (y - mean_y)
                     for x, y in points) / denom)
        return {"slope_ms_per_row": round(slope, 6),
                "intercept_ms": round(mean_y - slope * mean_x, 3)}

    def breakdown(size_rows, stat_key):
        fits = {part: regression([
            (r["rows"], r[part][stat_key]) for r in size_rows])
            for part in ("wall", "cpu", "off_cpu")}
        shares = {"cpu": None, "off_cpu": None}
        residual = intercept_residual = None
        if all(fits.values()):
            wall_slope = fits["wall"]["slope_ms_per_row"]
            residual = round(
                wall_slope - fits["cpu"]["slope_ms_per_row"]
                - fits["off_cpu"]["slope_ms_per_row"], 6)
            intercept_residual = round(
                fits["wall"]["intercept_ms"]
                - fits["cpu"]["intercept_ms"]
                - fits["off_cpu"]["intercept_ms"], 3)
            if wall_slope:
                shares = {
                    part: round(fits[part]["slope_ms_per_row"]
                                / wall_slope, 3)
                    for part in ("cpu", "off_cpu")}
        return {"fits": fits, "slope_shares": shares,
                "slope_sum_residual_ms_per_row": residual,
                "intercept_sum_residual_ms": intercept_residual}

    load_errors = {}
    load_before = read_load(load_errors)
    pause_calls = 0
    started_all = wall_clock()
    records = {size: [] for size in sizes}
    errors = {size: {} for size in sizes}
    size_bytes = {}
    with tempfile.TemporaryDirectory() as tmp:
        bases, works = {}, {}
        for size in sizes:
            base = os.path.join(tmp, f"synthetic-{size}.jsonl")
            _write_synthetic_ledger(base, size)
            got = ledger.verify(base)
            if not got["ok"] or got["rows"] != size:
                raise ValueError("合成台帳が検証を通らない")
            bases[size] = base
            works[size] = os.path.join(tmp, f"work-{size}.jsonl")
            size_bytes[size] = os.path.getsize(base)
        for round_index in range(repeats):
            if round_index and between_rounds is not None:
                between_rounds()
                pause_calls += 1
            shift = round_index % len(sizes)
            for size in sizes[shift:] + sizes[:shift]:
                shutil.copyfile(bases[size], works[size])
                wall_started = wall_clock()
                cpu_started = cpu_clock()
                error = None
                try:
                    run_append(works[size])
                except Exception as exc:  # 型名だけ残す
                    error = type(exc).__name__
                cpu_ms = max(0.0, cpu_clock() - cpu_started) * 1000
                wall_ms = max(0.0, wall_clock() - wall_started) * 1000
                if error:
                    bucket = errors[size]
                    bucket[error] = bucket.get(error, 0) + 1
                records[size].append({
                    "round": round_index, "wall_ms": wall_ms,
                    "cpu_ms": cpu_ms, "off_cpu_ms": wall_ms - cpu_ms,
                    "error": error})
        if append_one is None:
            for size in sizes:
                got = ledger.verify(works[size])
                if not got["ok"] or got["rows"] != size + 1:
                    raise ValueError("追記後の合成台帳が検証を通らない")
    elapsed_ms = max(0.0, wall_clock() - started_all) * 1000
    load_after = read_load(load_errors)

    size_rows = []
    for size in sizes:
        rows = records[size]
        wall_total = sum(r["wall_ms"] for r in rows)
        var_wall = statistics.pvariance([r["wall_ms"] for r in rows])
        var_cpu = statistics.pvariance([r["cpu_ms"] for r in rows])
        var_off = statistics.pvariance([r["off_cpu_ms"] for r in rows])
        size_rows.append({
            "rows": size,
            "bytes": size_bytes[size],
            "repeats": repeats,
            "wall": _duration_stats([r["wall_ms"] for r in rows]),
            "cpu": _duration_stats([r["cpu_ms"] for r in rows]),
            "off_cpu": _duration_stats([r["off_cpu_ms"] for r in rows]),
            "cpu_share_of_wall_total": (
                round(sum(r["cpu_ms"] for r in rows) / wall_total, 3)
                if wall_total > 0 else None),
            "off_cpu_share_of_wall_total": (
                round(sum(r["off_cpu_ms"] for r in rows) / wall_total, 3)
                if wall_total > 0 else None),
            "dominant_runs": {
                "cpu": sum(1 for r in rows
                           if r["cpu_ms"] > r["off_cpu_ms"]),
                "off_cpu": sum(1 for r in rows
                               if r["off_cpu_ms"] > r["cpu_ms"]),
                "off_cpu_at_least_80pct_wall": sum(
                    1 for r in rows
                    if r["off_cpu_ms"] >= 0.8 * r["wall_ms"]),
            },
            "variance_decomposition": {
                "total_variance_ms2": round(var_wall, 3),
                "cpu_variance_ratio": (
                    round(var_cpu / var_wall, 3) if var_wall > 0
                    else None),
                "off_cpu_variance_ratio": (
                    round(var_off / var_wall, 3) if var_wall > 0
                    else None),
                "covariance_term_ratio": (
                    round((var_wall - var_cpu - var_off) / var_wall, 3)
                    if var_wall > 0 else None),
            },
            "median_us_per_row": {
                part: (round(statistics.median(
                    [r[f"{part}_ms"] for r in rows]) * 1000 / size, 1)
                    if size else None)
                for part in ("wall", "cpu", "off_cpu")},
            "errors": dict(sorted(errors[size].items())),
        })
    zero = next((r for r in size_rows if r["rows"] == 0), None)
    return {
        "synthetic": True,
        "repeats": repeats,
        "elapsed_ms": round(elapsed_ms, 3),
        "pause_calls": pause_calls,
        "load1_before": load_before,
        "load1_after": load_after,
        "load_errors": dict(sorted(load_errors.items())),
        "sizes": size_rows,
        "fixed_cost_zero_rows": (
            {"wall_median_ms": zero["wall"]["median_ms"],
             "cpu_median_ms": zero["cpu"]["median_ms"],
             "off_cpu_median_ms": zero["off_cpu"]["median_ms"],
             "cpu_share_of_wall_total":
                 zero["cpu_share_of_wall_total"],
             "off_cpu_share_of_wall_total":
                 zero["off_cpu_share_of_wall_total"]}
            if zero is not None else None),
        "slope_breakdown_mean": breakdown(size_rows, "mean_ms"),
        "slope_breakdown_median": breakdown(size_rows, "median_ms"),
    }


def measure_ledger_verify_breakdown(
        rows=1160, repeats=20, *, wall_clock=time.perf_counter,
        cpu_clock=time.process_time, between_rounds=None,
        load_fn=ledger.system_load_average) -> dict:
    """ledger 検証のCPU時間を工程別に分けて合成台帳で実測する。

    合成台帳 (巡回所見と同形、実台帳には触れない) を作り、
    検証を構成する工程を1工程ずつ全行へ回すパスとして測る:
    read_split (ファイル読み取り+行分割) / json_parse
    (UTF-8復号+重複キー・定数を弾く json.loads) /
    hash_recompute (正規形 dumps+sha256 の再計算と比較) /
    shape_check (欄の集合・型・上限) / redump_compare
    (キー順+append と同じ形へ書き直して元の行と比較) /
    ts_chain (ts 書式・単調性・prev_hash の連なり)。
    あわせて ledger.verify 全体 (full_verify) も同じ回で測り、
    工程中央値の合計との差を residual として出す。

    工程を分けて回すため、入力 (行・解析済みレコード) は
    計測前に用意し、キャッシュや GC の効き方は実検証の
    交互実行とは違う。read_split も実検証の pread
    チャンク読みではなく全読み+分割である。したがって
    シェアは厳密な帰属ではなく、residual の大きさと
    あわせて読む。負荷の時間変化が特定工程へ寄らないよう
    工程の順序は回ごとに回す。台帳の中身・パスは集計へ
    持ち込まない。合成台帳が検証を通らなければ止める。
    読み取りのみで対処も記録もしない。
    """
    if type(rows) is not int or rows <= 0:
        raise ValueError("rows が不正")
    if type(repeats) is not int or repeats <= 0:
        raise ValueError("repeats が不正")
    if between_rounds is not None and not callable(between_rounds):
        raise ValueError("between_rounds が不正")

    def no_duplicates(pairs):
        record = {}
        for key, value in pairs:
            if key in record:
                raise ValueError("台帳が壊れている")
            record[key] = value
        return record

    def no_constants(_name):
        raise ValueError("台帳が壊れている")

    def parse_line(line):
        return json.loads(
            line.decode("utf-8"),
            object_pairs_hook=no_duplicates,
            parse_constant=no_constants)

    load_errors = {}

    def read_load():
        try:
            value = float(load_fn()[0])
        except Exception as exc:
            load_errors[type(exc).__name__] = (
                load_errors.get(type(exc).__name__, 0) + 1)
            return None
        return round(value, 3) if value == value else None

    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "synthetic.jsonl")
        _write_synthetic_ledger(path, rows)
        payload = ledger.verify(path)
        if not payload["ok"] or payload["rows"] != rows:
            raise ValueError("合成台帳が検証を通らない")
        size_bytes = os.path.getsize(path)
        # 読み先が FIFO・デバイスへ差し替えられると素の open は
        # 書き手待ちで止まり測定が戻らないため、初期読みも
        # 工程計測の read_split も止まらない読み方で読む
        # (between_rounds の間に差し替えられても固まらない。
        # 全読み+分割という工程の意味は変わらない)
        lines = _read_bytes_no_block(path).split(b"\n")[:-1]
        records = [parse_line(line) for line in lines]
        if len(lines) != rows or len(records) != rows:
            raise ValueError("合成台帳が検証を通らない")

        def pass_read_split():
            return len(
                _read_bytes_no_block(path).split(b"\n")) - 1

        def pass_json_parse():
            return sum(1 for line in lines if parse_line(line))

        def pass_hash_recompute():
            matched = 0
            for record in records:
                digest = record.get("hash")
                if (isinstance(digest, str) and len(digest) == 64
                        and all(c in "0123456789abcdef"
                                for c in digest)
                        and digest == ledger._record_hash(record)):
                    matched += 1
            return matched

        def pass_shape_check():
            for record in records:
                ledger._check_chain_shape(record)
            return len(records)

        def pass_redump_compare():
            matched = 0
            for line, record in zip(lines, records):
                if (list(record) == ledger._chain_field_order(
                        "detail" in record)
                        and json.dumps(
                            record, ensure_ascii=False).encode(
                                "utf-8") == line):
                    matched += 1
            return matched

        def pass_ts_chain():
            prev_hash = "genesis:empty"
            prev_ts = None
            count = 0
            for record in records:
                record_ts = ledger._chain_ts(record)
                if (prev_ts is not None and record_ts < prev_ts) \
                        or record.get("prev_hash") != prev_hash:
                    raise ValueError("合成台帳が検証を通らない")
                prev_hash = record["hash"]
                prev_ts = record_ts
                count += 1
            return count

        def pass_full_verify():
            got = ledger.verify(path)
            if not got["ok"]:
                raise ValueError("合成台帳が検証を通らない")
            return got["rows"]

        passes = [
            ("read_split", pass_read_split),
            ("json_parse", pass_json_parse),
            ("hash_recompute", pass_hash_recompute),
            ("shape_check", pass_shape_check),
            ("redump_compare", pass_redump_compare),
            ("ts_chain", pass_ts_chain),
            ("full_verify", pass_full_verify),
        ]
        samples = {name: {"wall": [], "cpu": []}
                   for name, _ in passes}
        load_before = read_load()
        pause_calls = 0
        started_all = wall_clock()
        for round_index in range(repeats):
            if round_index and between_rounds is not None:
                between_rounds()
                pause_calls += 1
            shift = round_index % len(passes)
            order = passes[shift:] + passes[:shift]
            for name, run in order:
                wall_started = wall_clock()
                cpu_started = cpu_clock()
                count = run()
                cpu_ms = max(0.0, cpu_clock() - cpu_started) * 1000
                wall_ms = max(
                    0.0, wall_clock() - wall_started) * 1000
                if count != rows:
                    raise ValueError("合成台帳が検証を通らない")
                samples[name]["cpu"].append(cpu_ms)
                samples[name]["wall"].append(wall_ms)
        elapsed_ms = max(0.0, wall_clock() - started_all) * 1000
        load_after = read_load()

    phase_names = [name for name, _ in passes
                   if name != "full_verify"]
    medians = {
        name: statistics.median(samples[name]["cpu"])
        for name, _ in passes}
    phase_sum_median = sum(medians[name] for name in phase_names)
    full_median = medians["full_verify"]
    phases = {}
    for name in phase_names:
        median_cpu = medians[name]
        phases[name] = {
            "cpu": _duration_stats(samples[name]["cpu"]),
            "wall": _duration_stats(samples[name]["wall"]),
            "median_cpu_us_per_row": round(
                median_cpu * 1000 / rows, 1),
            "share_of_phase_sum": (
                round(median_cpu / phase_sum_median, 3)
                if phase_sum_median > 0 else None),
            "share_of_full_verify": (
                round(median_cpu / full_median, 3)
                if full_median > 0 else None),
        }
    dominant = max(phase_names, key=lambda name: medians[name])
    return {
        "synthetic": True,
        "rows": rows,
        "bytes": size_bytes,
        "bytes_per_row": round(size_bytes / rows, 1),
        "repeats": repeats,
        "elapsed_ms": round(elapsed_ms, 3),
        "pause_calls": pause_calls,
        "load1_before": load_before,
        "load1_after": load_after,
        "load_errors": dict(sorted(load_errors.items())),
        "phases": phases,
        "phase_sum_median_cpu_ms": round(phase_sum_median, 3),
        "phase_sum_median_cpu_us_per_row": round(
            phase_sum_median * 1000 / rows, 1),
        "full_verify": {
            "cpu": _duration_stats(samples["full_verify"]["cpu"]),
            "wall": _duration_stats(
                samples["full_verify"]["wall"]),
            "median_cpu_us_per_row": round(
                full_median * 1000 / rows, 1),
        },
        "residual_median_cpu_ms": round(
            full_median - phase_sum_median, 3),
        "residual_share_of_full_verify": (
            round((full_median - phase_sum_median) / full_median, 3)
            if full_median > 0 else None),
        "dominant_phase": dominant,
        "dominant_share_of_phase_sum": (
            phases[dominant]["share_of_phase_sum"]),
    }


_MAX_LEDGER_TAIL_BYTES = 64 * 1024 * 1024


def _verify_ledger_tail(path, checkpoint) -> dict:
    """チェックポイント以降だけを厳密検証する試作 (実台帳未組込)。

    checkpoint は {rows, head_hash, byte_offset, last_ts}。
    byte_offset へ seek して末尾だけ読み、各行は全行検証と
    同じ _parse_chain_line / _chain_ts で確かめ、prev_hash は
    head_hash から、ts は last_ts から単調性を見る。チェック
    ポイントより前は一切読まないため、その範囲の改変は
    原理的に見えない (見逃し範囲は測定側で数える)。
    ファイルが byte_offset より短ければ切り捨てとして止める。
    台帳が FIFO 等へ差し替えられると素の open は書き手待ちで
    戻らないため、O_NONBLOCK で開いて通常ファイルか確かめて
    から読む。末尾は丸ごと読む試作のため上限を付け、超えたら
    読まずに止める。
    """
    offset = checkpoint["byte_offset"]
    rows = checkpoint["rows"]
    try:
        fd = os.open(path, os.O_RDONLY
                     | getattr(os, "O_NONBLOCK", 0))
    except (OSError, ValueError, TypeError):
        return {"ok": False, "tail_rows": 0, "broken_at": rows,
                "reason_class": "unreadable-ledger"}
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            return {"ok": False, "tail_rows": 0, "broken_at": rows,
                    "reason_class": "not-regular-file"}
        if info.st_size < offset:
            return {"ok": False, "tail_rows": 0, "broken_at": rows,
                    "reason_class": "truncated-below-checkpoint"}
        if info.st_size - offset > _MAX_LEDGER_TAIL_BYTES:
            return {"ok": False, "tail_rows": 0, "broken_at": rows,
                    "reason_class": "tail-too-large"}
        # os.pread の無い Windows でも読めるよう lseek + read
        os.lseek(fd, offset, os.SEEK_SET)
        chunks = []
        remaining = info.st_size - offset
        while remaining > 0:
            chunk = os.read(fd, min(1024 * 1024, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        rest = b"".join(chunks)
    except (OSError, ValueError, TypeError):
        return {"ok": False, "tail_rows": 0, "broken_at": rows,
                "reason_class": "unreadable-ledger"}
    finally:
        os.close(fd)
    if rest and not rest.endswith(b"\n"):
        return {"ok": False, "tail_rows": 0,
                "broken_at": rows + rest.count(b"\n"),
                "reason_class": "partial-tail-line"}
    lines = rest.split(b"\n")[:-1] if rest else []
    prev_hash = checkpoint["head_hash"]
    prev_ts = checkpoint["last_ts"]
    now = datetime.datetime.now(ledger.JST).replace(microsecond=0)
    for index, line in enumerate(lines):
        try:
            record = ledger._parse_chain_line(line)
            record_ts = ledger._chain_ts(record)
        except ValueError:
            return {"ok": False, "tail_rows": index,
                    "broken_at": rows + index,
                    "reason_class": "broken-tail-row"}
        if record_ts > now \
                or (prev_ts is not None and record_ts < prev_ts) \
                or record.get("prev_hash") != prev_hash:
            return {"ok": False, "tail_rows": index,
                    "broken_at": rows + index,
                    "reason_class": "broken-tail-chain"}
        prev_hash = record["hash"]
        prev_ts = record_ts
    return {"ok": True, "tail_rows": len(lines),
            "broken_at": None, "reason_class": ""}


def measure_ledger_incremental_verify(
        rows=1160, tail_sizes=(0, 10, 58, 116, 290, 580),
        repeats=20, *, wall_clock=time.perf_counter,
        cpu_clock=time.process_time, between_rounds=None,
        load_fn=ledger.system_load_average) -> dict:
    """増分検証試作のCPU時間比と改変見逃し範囲を合成台帳で測る。

    合成台帳 (実台帳には触れない) に対し、全行検証
    (ledger.verify) と、末尾 tail_sizes 行だけを見る増分検証
    (_verify_ledger_tail、チェックポイントは rows-tail 行時点の
    head_hash・byte_offset・last_ts) を順序回転で測り、CPU
    中央値の比と高速化倍率を出す。あわせて中央のチェック
    ポイント (rows//2) に対し改変ケースを合成し、全行検証と
    増分検証のどちらが検知するか (ok でないか) を数える。

    見逃しの読み方: チェックポイントより前とチェックポイント
    行自体を、連鎖を壊したまま (hash 再計算なし、または単行
    だけ再計算) 改変すると増分側では読まないため見えず、全行
    側だけが拾う。一方、前半を作り直して hash を末尾まで連鎖
    再計算するとチェックポイント head と末尾の prev_hash が
    合わなくなり増分側でも検知する (head が前半全体のアンカー
    になる)。末尾を hash 再計算まで含めて作り直す改変と、
    チェックポイント時点まで切り戻す改変は、署名のない hash
    チェーンでは全行検証でも見えない。逆にチェックポイント
    より短い切り捨ては全行では正常な短い台帳に見えるが増分
    側は byte_offset で検知する。行の削除・挿入で byte_offset が
    ずれるケースは、合成台帳の行長がほぼ一定なため検知側へ
    寄りうる (実台帳の可変長では偶然の一致がありうる)。
    中身・パス・hash は集計へ持ち込まない。対処はしない。
    """
    if type(rows) is not int or rows < 8:
        raise ValueError("rows が不正")
    try:
        tail_sizes = tuple(tail_sizes)
    except TypeError:
        raise ValueError("tail_sizes が不正") from None
    if (not tail_sizes
            or any(type(n) is not int or n < 0 or n > rows
                   for n in tail_sizes)
            or len(set(tail_sizes)) != len(tail_sizes)):
        raise ValueError("tail_sizes が不正")
    if type(repeats) is not int or repeats <= 0:
        raise ValueError("repeats が不正")
    if between_rounds is not None and not callable(between_rounds):
        raise ValueError("between_rounds が不正")

    load_errors = {}

    def read_load():
        try:
            value = float(load_fn()[0])
        except Exception as exc:
            load_errors[type(exc).__name__] = (
                load_errors.get(type(exc).__name__, 0) + 1)
            return None
        return round(value, 3) if value == value else None

    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "synthetic.jsonl")
        _write_synthetic_ledger(path, rows)
        payload = ledger.verify(path)
        if not payload["ok"] or payload["rows"] != rows:
            raise ValueError("合成台帳が検証を通らない")
        size_bytes = os.path.getsize(path)
        lines = _read_bytes_no_block(path).split(b"\n")[:-1]
        records = [json.loads(line) for line in lines]
        offsets = [0]
        for line in lines:
            offsets.append(offsets[-1] + len(line) + 1)

        def checkpoint_at(cp_rows):
            if cp_rows == 0:
                return {"rows": 0, "head_hash": "genesis:empty",
                        "byte_offset": 0, "last_ts": None}
            return {
                "rows": cp_rows,
                "head_hash": records[cp_rows - 1]["hash"],
                "byte_offset": offsets[cp_rows],
                "last_ts": ledger._chain_ts(records[cp_rows - 1]),
            }

        variants = [("full", None)] + [
            (f"tail-{tail}", tail) for tail in tail_sizes]
        checkpoints = {tail: checkpoint_at(rows - tail)
                       for tail in tail_sizes}
        for tail in tail_sizes:
            got = _verify_ledger_tail(path, checkpoints[tail])
            if not got["ok"] or got["tail_rows"] != tail:
                raise ValueError("合成台帳が検証を通らない")

        samples = {name: {"wall": [], "cpu": []}
                   for name, _ in variants}
        load_before = read_load()
        pause_calls = 0
        started_all = wall_clock()
        for round_index in range(repeats):
            if round_index and between_rounds is not None:
                between_rounds()
                pause_calls += 1
            shift = round_index % len(variants)
            for name, tail in variants[shift:] + variants[:shift]:
                wall_started = wall_clock()
                cpu_started = cpu_clock()
                if tail is None:
                    ok = ledger.verify(path)["ok"]
                else:
                    ok = _verify_ledger_tail(
                        path, checkpoints[tail])["ok"]
                cpu_ms = max(0.0, cpu_clock() - cpu_started) * 1000
                wall_ms = max(
                    0.0, wall_clock() - wall_started) * 1000
                if not ok:
                    raise ValueError("合成台帳が検証を通らない")
                samples[name]["cpu"].append(cpu_ms)
                samples[name]["wall"].append(wall_ms)
        elapsed_ms = max(0.0, wall_clock() - started_all) * 1000
        load_after = read_load()

        # 改変ケース: 中央チェックポイントで全行/増分の検知を比べる
        cp = rows // 2
        checkpoint = checkpoint_at(cp)

        def dump(recs):
            return b"".join(
                (json.dumps(r, ensure_ascii=False) + "\n").encode(
                    "utf-8") for r in recs)

        def fresh():
            return [json.loads(line) for line in lines]

        def rehash_from(recs, start):
            prev = (recs[start - 1]["hash"] if start
                    else "genesis:empty")
            for rec in recs[start:]:
                rec["prev_hash"] = prev
                rec["hash"] = ledger._record_hash(rec)
                prev = rec["hash"]
            return recs

        def changed(index, rehash):
            recs = fresh()
            recs[index]["result"] = "tampered"
            if rehash == "single":
                recs[index]["hash"] = ledger._record_hash(
                    recs[index])
            elif rehash == "chain":
                rehash_from(recs, index)
            return dump(recs)

        before, at_cp, tail_first = cp // 2, cp - 1, cp
        deleted_before = fresh()
        del deleted_before[before]
        inserted_before = fresh()
        inserted_before.insert(before, dict(inserted_before[before]))
        deleted_tail = fresh()
        del deleted_tail[tail_first]
        cases = [
            ("pre-value", changed(before, None)),
            ("pre-value-rehash-single", changed(before, "single")),
            ("pre-rewrite-rehash-chain", changed(before, "chain")),
            ("pre-delete-row", dump(deleted_before)),
            ("pre-insert-row", dump(inserted_before)),
            ("checkpoint-row-value", changed(at_cp, None)),
            ("checkpoint-row-rehash-single",
             changed(at_cp, "single")),
            ("tail-value", changed(tail_first, None)),
            ("tail-value-rehash-single",
             changed(tail_first, "single")),
            ("tail-rewrite-rehash-chain",
             changed(tail_first, "chain")),
            ("tail-delete-row", dump(deleted_tail)),
            ("truncate-below-checkpoint",
             dump(fresh()[:cp - 1])),
            ("truncate-to-checkpoint", dump(fresh()[:cp])),
            ("truncate-partial-tail",
             dump(fresh()[:cp + 1]) + lines[cp + 1][:40]),
        ]
        case_rows = []
        for name, blob in cases:
            case_path = os.path.join(tmp, "case.jsonl")
            _write_bytes_no_block(case_path, blob)
            case_rows.append({
                "case": name,
                "full_detected": not ledger.verify(case_path)["ok"],
                "incremental_detected": not _verify_ledger_tail(
                    case_path, checkpoint)["ok"],
            })

    full_median = statistics.median(samples["full"]["cpu"])
    tail_rows = []
    for tail in tail_sizes:
        name = f"tail-{tail}"
        median_cpu = statistics.median(samples[name]["cpu"])
        tail_rows.append({
            "tail_rows": tail,
            "checkpoint_rows": rows - tail,
            "cpu": _duration_stats(samples[name]["cpu"]),
            "wall": _duration_stats(samples[name]["wall"]),
            "median_cpu_ratio_vs_full": (
                round(median_cpu / full_median, 4)
                if full_median > 0 else None),
            "speedup_vs_full": (
                round(full_median / median_cpu, 2)
                if median_cpu > 0 else None),
            "median_cpu_us_per_tail_row": (
                round(median_cpu * 1000 / tail, 1) if tail else None),
        })
    missed = [c["case"] for c in case_rows
              if c["full_detected"]
              and not c["incremental_detected"]]
    both_missed = [c["case"] for c in case_rows
                   if not c["full_detected"]
                   and not c["incremental_detected"]]
    return {
        "synthetic": True,
        "rows": rows,
        "bytes": size_bytes,
        "bytes_per_row": round(size_bytes / rows, 1),
        "repeats": repeats,
        "elapsed_ms": round(elapsed_ms, 3),
        "pause_calls": pause_calls,
        "load1_before": load_before,
        "load1_after": load_after,
        "load_errors": dict(sorted(load_errors.items())),
        "full_verify": {
            "cpu": _duration_stats(samples["full"]["cpu"]),
            "wall": _duration_stats(samples["full"]["wall"]),
            "median_cpu_us_per_row": round(
                full_median * 1000 / rows, 1),
        },
        "tails": tail_rows,
        "tamper": {
            "checkpoint_rows": cp,
            "tail_rows": rows - cp,
            "cases": case_rows,
            "full_detected": sum(
                c["full_detected"] for c in case_rows),
            "incremental_detected": sum(
                c["incremental_detected"] for c in case_rows),
            "incremental_missed_but_full_detected": missed,
            "both_missed": both_missed,
            "incremental_only_detected": [
                c["case"] for c in case_rows
                if c["incremental_detected"]
                and not c["full_detected"]],
        },
    }
