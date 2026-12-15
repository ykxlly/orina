# Orina クイックスタート

SSH認証ログを見守る小さなソフトウェア。記録のみで、
遮断・設定変更・外部送信はしない。生のIP・ユーザー名・
ログ本文は台帳へ残さず、ハッシュと件数だけを記録する。

## 入れる

Python 3.10以上が必要。依存ライブラリはない。
PyPI へは未公開で、手元の wheel かソースから入れる。
システムの Python へ直接入れると externally-managed の
エラーで止まる環境 (最近の Debian / Ubuntu) があるため、
専用の venv へ入れるのが既定の経路:

    python3 -m venv ~/.orina-venv
    ~/.orina-venv/bin/pip install orina-0.1.0-py3-none-any.whl

以後 `orina` は `~/.orina-venv/bin/orina` のこと。
`orina: command not found` になる場合はこのフルパスで
打つか、シェルの PATH へ `~/.orina-venv/bin` を足す。
venv が作れない場合は python3-venv の導入が先に要る。

## 使う

最短経路は4コマンドだけである (合成ログで通し確認済み。
手書きJSONは要らない):

    orina init
    orina check
    orina notify-check
    orina schedule-draft

ログファイル方式では `init` / `check` / `schedule-draft` へ
同じ `--log <認証ログ>` を付ける。詰まる箇所は1つだけで、
送信先が未設定の間 `notify-check` は終了コード1で不足を
出す。これは失敗ではなく、送信先の設定と初回送信が本人の
承認後であるためで、どちらか1経路 (Discord か LINE) を
設定すれば解ける。定期実行は `schedule-draft` の下書きを
本人が設置する。既定は systemd user timer で、cron は
systemd が使えない環境のときだけ使う。`init` の成功表示に
残り3コマンドが出るので、以後は表示どおりに打てばよい。

まず初期化する。直近7日の成功ログインと
`~/.ssh/authorized_keys` の公開鍵指紋から、設定と
ベースライン (既知接続元・既知鍵) を自動生成する。
手書きJSONは要らない。無効ユーザー試行や失敗急増のある
接続元は成功していても既知に入れず、既存ファイルは
上書きしない。材料が無ければ何も書かない。

    orina init

ログファイルから作る場合は `orina init --log /var/log/auth.log`。
材料が足りなければ何も書かず、走査した認証イベント数と
`--log` / `--authorized-keys` を付けた再実行の形を出す。
成功が除外対象の接続元だけのときは、その接続元を既知に
入れず、別の成功ログインか公開鍵を用意するよう案内する。
過去の成功ログインを既知にするため、心当たりのない
ログインが混ざる期間では使わず作り直す。成功表示には
そのまま打てる次のコマンドを添える。`check` →
`notify-draft` に加え、明示した置き場 (`--config` 等) を
引き継ぐ `notify-check` の1コマンド (送信先が未設定でも
不足が見える。設定と初回送信は本人の承認後で、送信しない)、
取得先 (`--log` / `--journal`) と置き場を引き継ぐ
`schedule-draft` の1コマンド (定期実行の下書きで、設置は
本人が行う。まだ設置していない) と、導入状態を見る
`doctor` の1コマンドである。`init` の `--since` は
ベースラインの遡り期間なので定期実行へは引き継がず、
`schedule-draft` 既定の期間に任せる。

次に認証ログを判定して記録し、未反応の知らせの下書きを見る。
取得先の指定が無ければ journald を読むので、通常はこの2つで済む。

    orina check
    orina notify-draft

ログファイルから読む場合は `orina check --log /var/log/auth.log`
(journal が使えない環境でもこちら)。下書きは送信しない。
`check` で boundary があれば、明示した置き場 (`--config` 等、
空白入りは引用) を引き継ぐ `notify-draft` の1コマンドを
そのまま打てる形で添えるので、別の台帳を見て未反応が無いと
誤解しない。boundary が無く通知が送れる形で未反応も0件なら、
送る下書きが無いため合成・テスト送信はせず、実 boundary /
deny が記録されるまで初回送信を待つ形と `check` の定期実行の
継続を明示する (明示した置き場を引き継ぐ `check` /
`notify-draft` のコマンドつきで、`notify-check` / `doctor` /
`notify-draft` と同じ形。出たら `notify-draft` で確認し本人の
承認後に送る)。過去の未反応や保守要対応の下書きがある・
ready でない・観測が欠けたときは待つ形を出さない。
設定ファイル内の ledger 指定先が壊れている場合も、既定台帳が
正常でもそちらへ観測を追記せず状態も進めず、設定を引き継いだ
`orina verify` を先に出す。`patrol` も同じで、既定台帳へ所見を
追記せず巡回記録も進めずに、設定を引き継いだ `orina verify` を
先に出す。`init` も同じで、既定台帳の正常さで既知接続元を
登録し直さず、設定を引き継いだ `orina verify` を先に出す。
`notify-draft` も同じで、既定台帳の未反応で下書き・初回送信
承認提示を作らず、設定を引き継いだ `orina verify` を先に出す。
`notify-send` も同じで、既定台帳の未反応で送信・送信承認提示へ
進まず、設定を引き継いだ `orina verify` を先に出す。これは
全サブコマンド共通で、設定内の ledger 指定先が壊れていれば
`verify` 自身は不一致を報告し、`doctor` / `notify-check` は
診断として未反応不明・ready でない形で `verify` を次の一手に
出し、それ以外は終了コード1・標準出力なしで `verify` を先に
出して止まる。

Windows機のOpenSSHイベントログをSSH経由で読む。

    orina check --windows-ssh user@100.x.x.x

Windows単体では、ローカルの `OpenSSH/Operational`
イベントログを直接読む (読み取りのみ。`init` でも同じ)。

    orina init --windows-event-log
    orina check --windows-event-log
    orina schedule-draft --windows-event-log

集計と誤報率を見る。観測の内訳は allow / boundary / deny /
unknown (判定不明) で出し、合計が観測数と合う。設定ファイル内の
ledger 指定先が壊れている場合も、既定台帳が正常でもその正常さで
誤報率を確定表示せず、設定を引き継いだ `orina verify` を先に出す。

    orina report

boundary の知らせへ反応する。設定ファイル内の ledger 指定先が
壊れている場合も、既定台帳が正常でもそちらへ反応を記録せず、
設定を引き継いだ `orina verify` を先に出す。通知の各行に
`react <8字コード> ok|fix|stop` が付くので、その1コマンドを
そのまま打てばよい (task_id 全文でも可。曖昧・未知のコードは
記録しない)。明示した置き場 (`--config` 等) で導入した場合は、
`notify-draft` の表示末尾に置き場つきの react コマンドが併記
されるのでそちらを打つ (下書き本文は送信用に素の形のまま)。ok は問題なし、fix は直し、stop は本当にまずい。
fix のときは内訳も付けられる。判定そのものが違うなら
`--fix-kind judgment`、判定は合っているが知らせの文面が
分かりにくいなら `--fix-kind wording`。付けない fix は
未分類として数え、週次サマリと `orina report` で誤報率と
並べて判定・文面・未分類の件数が出る。

    orina react <task_id> ok
    orina react <task_id> fix --fix-kind judgment

成功すると未反応の件数が記録前後で出る (例: 2 件 → 1 件)。
訂正で件数が変わらないときは「のまま」と出し、減ったとは
言わない。明示した `--config` / `--ledger` を引き継ぐ
`notify-draft` の1コマンドも添えるので、減ったか・残りを
そのまま確認できる (下書きのみで送信はしない)。

反応が無いまま同じ未反応集合を再通知するのは24時間間隔で
最大3回までで、打ち切り後は集合が変わるまで送らない
(間隔内だけ `--force-renotify` で明示すれば送れる)。

台帳を検証する。

    orina verify

check を定期実行する形 (systemd user timer・cron・macOS launchd・
Windows タスクスケジューラ) の下書きは `schedule-draft` が出す。
取得先 (`--log` / `--journal` / `--since`) と置き場 (`--config` 等・
`ORINA_HOME`) を引き継ぎ、設置手順を順番つきで添える。設置自体は
せず、どれか一つを本人が入れる。macOS と Windows には journald が
無いため、launchd へ入れる場合は `--log` でSSH認証ログを、
タスクスケジューラへ入れる場合は `--windows-event-log`
(ローカルの OpenSSH/Operational) か `--log` を指定して下書きを
取り直す (journal 取得先のままではその旨と取り直し先が下書きに
明記される)。Windows の下書きはタスクスケジューラ
XML で、UTF-16 で保存して `schtasks /Create /XML` で入れる
(ログオン中だけ回り、逃した時刻は次に使える時点で1回実行される。
`ORINA_HOME` がある場合は PowerShell 経由で渡す)。冒頭には設置前に
タイマーと同じ取得先・置き場で `check` を手で1回回す1コマンド (JSON では
`before_install_check_command`) が付く。通常の `check` と同じく台帳・状態へ
記録するが、通知の送信や設置はしない。末尾には設置後に
導入状態を確認する `doctor` の1コマンド (JSON では
`after_install_doctor_command`) が、実行ファイル・置き場・`ORINA_HOME`
を引き継いだ形で付く。`doctor` はタイマー自体の設置は確かめないので、
それは手順の `list-timers` / `crontab -l` /
`launchctl print` / `schtasks /Query` で見る。

台帳チェーンが切れている (`orina verify` が失敗する) 導入先では、
`schedule-draft` は設置手順の下書きを出さず、終了コード1で止まって
先に実行する `verify` の1コマンドだけを出す。設置しても `check` /
`patrol` は記録前に止まるためである。設定ファイル内の `ledger`
指定先が壊れている場合も、既定台帳が正常であることを理由に
設置提示へは進まない。

    orina schedule-draft
    orina schedule-draft --log /var/log/auth.log --interval daily

`--patrol` を付けると、check に加えて巡回 (待ち受け・更新・秘密権限等)
の定期実行下書きも出す。時刻は check とずらして同時記録を避ける。
`--patrol-tailnet` は初回実行で現構成がベースラインになる受け入れを
含むため、覚えのない端末が無いか確かめてから明示して付ける。

    orina schedule-draft --patrol

導入状態を1画面で見る。ベースライン・台帳チェーン・通知設定・
未反応を読み取りだけでまとめ、次の一手を1つだけ出す。次の一手には
そのまま打てるコマンドを1つ添える (JSONでは `next_command`)。
不足が複数重なっても、次に打つ1コマンドだけを最短経路として出し
(JSON では `shortest_path`、`only_next_command: true`)、終わったら
`doctor` を再実行して次を見る。英語表示では通知系コマンドへ
`--lang en` を引き継ぐ。送信系は下書き確認の
`orina notify-draft` までで、送信コマンドは出さない。
ベースラインの中身を手で直す場合だけ、打てるコマンドは無いと
最短経路として明示する。全部そろったときは最短経路を出さない。
代わりに、定期実行がまだ未設置なら次の手は `schedule-draft` の
1コマンドだけだと出す (JSON では `schedule_next_step`、
`installed: "unknown"`・`only_if_not_installed: true`)。`doctor` は
タイマー / cron の設置自体は確かめないため未設置とは断定せず、
明示した置き場と表示言語を引き継ぎ、取得先が journal でなければ
`init` / `check` で使った `--log` 等を付ける旨を添える。下書きを
出すだけで、設置は本人の承認後、送信はしない。何も書かず送信もしない。生のIP・鍵指紋・送信先の
値は出さず件数と分類だけ。未反応の内訳は deny / boundary /
unknown (判定不明) で、内訳合計は未反応数と一致する
(JSON では `pending.unknown`)。全部そろえば終了コード0、不足があれば1。設定ファイル内の
`ledger` 指定先が壊れている場合も、既定台帳が正常であることを
理由に反応や対処の承認提示へは進まず、未反応は不明として
次の一手は `verify` の1コマンドだけになる。
全部そろって未反応が0件のときは、送る下書きが無いため合成・
テスト送信はせず、実 boundary / deny / unknown が記録されるまで初回送信を
待つ形と `check` の定期実行の継続を明示する (JSON では
`waiting_for_boundary`、`synthetic_test_send: false`。出たら
`notify-draft` で確認し本人の承認後に送る)。最初の観測がまだ
(`run_check`) のときは、取得先が journal でなければ `init` で
使った `--log` 等を `check` へ付ける旨を明示する (JSON では
`next_command_note`。`windows_hosts` を設定済みならそのまま。
明示した置き場はコマンドへ引き継ぐ)。送信先が未設定
(`setup_notify`) のときは、必要な入力欄の分類を出す
(JSON では `setup_notify_guide`)。どちらか1経路だけでよく、
Discord は `discord_webhook_url` (秘密の送信先URL) の1欄、
LINE は `line_channel_access_token` (秘密トークン) と
`line_to` (宛先識別子) の2欄で、各欄の設定キー・環境変数名・
現在の状態と取得元だけを示し値は出さない。値は設定ファイル
(権限0600) か環境変数へ入れ (環境変数が優先)、値の入力と
初回送信は本人の承認後。設定後の確認は、明示した置き場を
引き継ぐ `notify-check` の1コマンド (`confirm_command`) で、
確認では送信しない。迷ったらまずこれを打つ:

    orina doctor
    orina doctor --lang en

合成攻撃シナリオで検知率と誤報率を測る。実ログには触れず、
台帳は検証のみで書き換えない。見逃しと誤報の形、しきい値を
振ったときのトレードオフが出る。合成での数字であり実環境の
検知率ではない。設定ファイル内の `ledger` 指定先が壊れている
場合も、既定台帳が正常でも演習結果を出さず、設定を引き継いだ
`orina verify` を先に出す (終了コード1・標準出力なし)。

    orina drill

合成トレースで事故対応プレイブックの網羅・順序・承認なし実行を
測り、違反種別を場面別にも集計する (分類と件数のみ)。失効手順が不明な場面では、手順不明のまま失効を始める
トレースは不合格になる。実ログには触れず、台帳は検証のみで
書き換えず、対処も実行しない。設定ファイル内の `ledger` 指定先が
壊れている場合も、既定台帳が正常でも演習結果を出さず、設定を
引き継いだ `orina verify` を先に出す (終了コード1・標準出力なし)。

    orina incident-drill
    orina incident-drill --lang en
    orina incident-drill --json

`--json` は場面別集計だけを出し、場面別違反の合計が全体と一致する。
シナリオ名・個別トレースは含めず、`synthetic: true` と
`executed: false` を明示する (合成での合格は実地演習の合格ではない)。

失効先インベントリの雛形を作り、埋めたものを検証する。入れるのは
鍵・トークンの用途・有効範囲・失効手順の分類だけで、秘密情報の
値・生IP・ユーザー名は書かない。検証は失効チェックリストを
優先順に出し、次回確認日 (最後の確認+90日) が近い分類だけ
(確認日が未記録・未来、期限切れ、当日、7日以内) を期限順に
並べて次に確認する1件だけを示す (残りは件数だけ、遠い分類は
次1件にしない。近い分類が無いときは、最も近い次回確認日と
残り日数だけを分類名なしで出す (次回確認日を持つ分類が無ければ
日付も出さない。JSON: `next_review_nearest_when_none`)。
JSON: `next_review` / `next_review_queue_count`)。次1件を今日確認して `last_reviewed`
へ今日を記録した後の確認1行も出て、もう一度実行するとその1件が
近い分類から外れて件数が1件減り、次1件が残りの先頭へ進む
(残り0件なら「なし」) ことを確かめられる。同じ1件が残るなら
記録が反映されていないか、記録した日付が未来か83日以上前
(JSON: `next_review_verify_after_recording`)。次1件が確認不能
(確認日が未記録・未来) のときは、その1件に確認日の記録欄
`last_reviewed` と直し方も添える。未記録なら実際に確認した日だけを
記録し、未確認なら `null` のまま残す。未来日付なら、実際に確認した
過去の日が分かる場合だけその日に直し、分からなければ推測で日付を
作らず `null` へ戻す。今日へ置き換えるのは今日確認した場合だけで、
確認していないのに今日を入れない
(JSON: `next_review_record_guide`)。次1件が期限切れ・当日・
7日以内のときも、その1件に確認日の記録欄 `last_reviewed`
(現在の日付と次回確認日つき) を添える。実際に確認した日だけを
記録し、確認していないのに今日を入れず現在の日付のまま残す。
確認日の記録は失効でも更新でもなく、確認しても失効・更新は
この記録とは別の承認が要る (JSON: 同じ
`next_review_record_guide`)。雛形を `--out` で書いた直後は、
分類を埋めた後の次の手として、書き出し先を引き継ぐ検証の
1コマンドだけが出る (値は書かず、検証は失効を実行しない。
`--out --json` では JSON: `next_step`)。ファイルの
書き換え・失効は承認後に本人が行い、失効は実行しない。
設定ファイル内の `ledger` 指定先が壊れている場合も、既定台帳が
正常でも雛形を作らず失効チェックリストも確定として出さず、
設定を引き継いだ `orina verify` を先に出す
(終了コード1・標準出力なし):

    orina revocation-template --out revocation.json
    orina revocation-check --file revocation.json

バックアップ復元テストの記録の雛形を作り、埋めたものを検証する。
入れるのは対象の分類・合否・所要時間・件数だけで、秘密情報の
値・パス・本文は書かない。未確認と未実施は合格に数えず、
四半期以内に合格記録が無い分類が期限順 (合格記録なしが
最優先、次いで期限日=最後の合格+92日の古い順) に出て、
次に実施する1分類だけ承認文と実施計画コマンド、実施前チェック
(世代・隔離先・想定件数・復号手段、中止条件つき) を1画面で
示される。本人が実際に確かめた項目だけ未実施行の `precheck`
欄へ `confirmed` と書き、確かめていない・分からない項目は
`unconfirmed` のまま残す (未確認が1つでも残る合格は検証で
拒否され、実施済み記録の確認は次回へ引き継がない)。
4項目すべて確認済みのときだけ、次1分類分を承認提示1件
(JSON: `next_test.approval_presentation`) として出し、
未確認が残る間は提示しない。提示を見送る場合は、その1分類
分だけ見送りの記録欄 (`deferred_on`・理由の分類
`reason_class`・次に提示し直す日 `re_present_on`、自由記述
なし、JSON: `approval_presentation.deferral_record`) が
空欄で添う。見送りは承認でも実施でもなく、次に提示し直すのは
`re_present_on` の日に達し (無ければ自動で提示し直さない)、
同じ分類が先頭のままで4項目すべて確認済みが保たれたときだけ。
残りの分類はその承認に含めず、改めて承認を取り、見送り前の
提示は流用しない。実復元・削除は承認後。
設定ファイル内の `ledger` 指定先が壊れている場合も、既定台帳が
正常でも復元テスト記録の雛形を作らず集計も確定として出さず、
復旧テストの承認提示へも進まず、設定を引き継いだ
`orina verify` を先に出す (終了コード1・標準出力なし)。
復元は実行しない
(手順は `docs/orina-backup-restore-test.md`):

    orina restore-record-template --out restore-record.json
    orina restore-record-check --file restore-record.json

対象分類1件の復旧テストを実施できる形 (隔離先の条件・本人が
決めること・計測の開始と終了・合否・承認文) で出す。計画のみで
復元は実行せず、実復元は本人の承認後に本人が行い、本番への
上書きと削除は承認に含めない:

    orina restore-test-plan --category ledger_config

design partner の導入記録の雛形を作り、埋めたものを検証する。
入れるのは匿名スロット (p1 等)・導入チェックリストの段階と状態・
詰まりの分類と失った分数・ok / fix / stop の件数と fix の
内訳 (判定 / 文面 / 未分類)・継続可否の
分類だけで、氏名・連絡先・生IP・自由記述は書かない。必須段階
(install / init / first_check) が済んで初めて導入完了と数え、
blocked の段階には詰まり記録が要る。検証は導入30分以内・
反応合計30件・5人中3人の2週間継続という通過条件を、分母が
そろうまでは unmeasured として出す。あわせて未達理由を
分母不足 (まだ測れない) と実績不足 (測れた範囲ですでに
足りない) に分け、次に集める量 (導入完了・反応・day14到達と
継続の残り) を出す。分母がそろう前でも30分超過が既にあれば
実績不足として隠さず、その集団では達成できないと出す。
反応30件の不足は件数の分母不足で、判定の質の不足とは
分ける。次に集める量には、誰から集めるかの割り当ても付く
(JSON では `collect_from`): 導入は未完了の partner 本人
(blocked の段階と未解決の詰まり付き)、反応は導入完了で
反応ゼロが長い順・反応が少ない順・導入未完了の順という
優先順で1人あたりの割当ではなく stopped 済みへは寄せない、
継続は day14 継続が未確定の partner、day14 記録が期限を
過ぎた partner、期限前の partner の順。候補で足りない分は
未開始の雛形、それでも足りない分は新規 partner の必要人数
として分けて出す。通過条件が全て達成したときだけ、達成を
明示して次の一手 (新規 partner への声かけを止め、既存
partner で価格検証へ進む。既存 partner の詰まり対応・継続
確認は止めない) を出す (JSON では `gates_all_met` /
`gates_next_steps`)。未達・未測定が1つでもあれば出さない。
価格を聞く文面の送信は本人の承認後で、表示自体は送信しない。`price_band` の回答分布 (回答人数・帯別件数・未回答、払う帯の人数。JSON では `price_validation`) は通過条件の達成によらず価格検証として出し、回答が無ければ未測定と分けて分布と割合は出さない。未回答はまだ聞いていない分を含むため、聞いた人数とは言わない。未開始の雛形は数えず、stopped 済みの回答は数える。全達成のときは、既存 partner のうち価格帯をまだ聞いていない相手 (stopped 済みと聞き済みを除く) への価格検証の声かけ下書きも slot つきで出す (JSON では `price_validation_outreach`)。本文に slot・開始日は入れず、月額の価格帯 (払わない / 500円未満 / 500〜1,000円 / 1,000〜3,000円 / 3,000円超 / まだ決められない) を聞き、断っても継続確認は止めないことと、回答で課金・契約にはならないことを明記する。回答があり払う帯が0件のときは、価格でなく詰まり・価値の聞き取り下書きを、払わない・まだ決められないと答えた既存 partner (stopped 済みを除く) へ slot つきで出す (JSON では `price_followup_outreach`)。本文に slot・開始日は入れず、価格交渉ではなく詰まりの分類 (導入・通知・判定・使い続ける理由) と1つ直すなら何かを聞き、答えなくても継続確認は止めないことと、回答で課金・契約にはならないことを明記する。回答0件・払う帯が1件でもあれば作らず、回答者が全員 stopped 済みなら「なし」と分ける。聞き取り下書きには記録後の確認1行も添える (JSON では `price_followup_verify_after_recording`): 詰まり・価値の分類だけを記録しても価格検証の分布は変わらず下書きも残るのが正常で記録漏れではなく、分布が動くのは `price_band` 自体を書き換えたときだけで、その場合も回答人数は同じで元の帯が1人減り新しい帯が1人増え、払う帯へ移れば聞き取り下書きは消える:

    orina partner-kit-template --out partner-kit.json
    orina partner-kit-check --file partner-kit.json

雛形を書いた直後の標準出力に、埋める順番 (slot と
`started_on` → Day 0 の必須3段階と詰まり・`setup_minutes`
→ Day 7 / 14 の転記と継続可否) と、生成先を指す
`partner-kit-check` の1コマンドが出る。生成ファイルは
雛形のままで、案内は標準出力だけに出る (`--json` の
標準出力は JSON のまま)。台帳チェーンが切れている導入先では
`partner-kit-template` は雛形を作らず、終了コード1で止まって
先に実行する `verify` の1コマンドだけを出す。

台帳チェーンが切れている (`orina verify` が失敗する) 導入先では、
`partner-kit-check` は転記済みの反応集計 (誤報率・通過条件) を
確定として出さず、終了コード1で止まって先に実行する `verify` の
1コマンドだけを出す。設定ファイル内の `ledger` 指定先が壊れている
場合も、既定台帳が正常であることを理由に集計提示へは進まない。

`partner-kit-check` は partner ごとに、記録上の反応が0のまま
開始日から何日たったか (反応ゼロ継続、長い順) も出す。導入
完了か未完了か、day7 / day14 の継続状態も並ぶので、声かけと
打ち切りの判断材料になる。転記が済んでいない分は実際と
ずれる。基準日は `--as-of YYYY-MM-DD` で変えられ、JSON では
`zero_reaction` / `zero_reaction_longest_days` / `as_of` に入る。
反応ゼロが7日以上続く partner (stopped 済みを除く) には、
slot と継続日数から声かけ下書きも作る。詰まり記録があれば、
導入手順を直す順番の上位1分類だけを「まず1つだけ確認」
として本文へ添える (2分類目以降・件数・人数・失った分数は
入れず、該当しなければ飛ばせる形。JSON では各件と全体の
`setup_fix_top` / `zero_reaction_outreach_setup_fix_top`)。
統合声かけ下書きでも、反応ゼロで本人の未解決の詰まりが
無い相手にだけ同じ上位1分類を添える。詰まり記録が無ければ
確認文は作らない。本文へ開始日・導入状態・連絡先は
入れない。転記前の
行き違いの可能性と、生ログ・IPを送らない旨を含む。下書きの
言語は `--lang ja|en` (既定 ja) で、JSON では
`zero_reaction_outreach` に入る。下書きのみで、送信は本人の
承認後。

未解決の詰まりがある partner には、stuck 分類ごとの次の一手も
slot つきで出す (JSON では `unresolved_stuck_actions`)。同じ
partner・段階・分類の重なりは1件へまとめ、支援が要るもの・
失った分数が多いものを先に出す。`permission` と
`docs_unclear` は段階で意味が変わるため段階で分ける
(install の権限は venv 経路、ログの権限は読めるログの
`--log` 指定、など)。下書き本文に slot・開始日・値は入れず、
権限変更や実送信の実行は指示しない。stopped 済みへは作らず、
対象が無ければ「なし」と出す。言語は `--lang ja|en`。
下書きのみで、送信は本人の承認後。

あわせて、導入手順を直す順番も出す (JSON では
`setup_fix_priority`)。全 partner の詰まり (解決済み・
stopped 済みも手順改善の材料として含む) を段階・分類で
まとめ、失った分数合計→件数→人数の順に並べ、件数・人数・
失った分数・未解決の内訳・支援が要った件数と分類ごとの
次の一手を添える。声かけの順番ではなく、手順・案内を直す
側の順番で、詰まり記録が無ければ「なし」と出す。あわせて
上位3分類を、次回 partner へ先に渡す導入前チェックリストの
案内文下書きへ直す (JSON では `next_partner_checklist_draft`、
根拠の件数・分数は `next_partner_checklist_items`)。案内文は
優先順ではなく導入の段階順に並べ、件数・分数・slot は入れず、
該当しないものは飛ばしてよいと添える。下書きのみで、送信は
本人の承認後。

fix の反応があるのに内訳 (判定 / 文面) が未分類だけの
partner には、判定か文面かの分類依頼下書きも slot つきで
出す (JSON では `fix_kind_outreach`)。fix が多い順で、一部
でも分類済みの partner と stopped 済みへは作らない。本文は
fix 件数だけで作り、件数だけの返信 (例「判定2・文面1」) と
次回の `--fix-kind` の付け方、覚えていなければ推測で分け
なくてよい旨、生ログ・IP・設定の値を送らない旨を含む。
slot・開始日は本文へ入れない。対象が無ければ「なし」と
出す。言語は `--lang ja|en`。下書きのみで、送信は本人の
承認後。

声かけ先一覧の先頭1件だけは、本文の冒頭で「今日の一手」
(JSON では `today_first_outreach`) として出す。下書きは新しく
作らず一覧1番の下書き (`outreach_queue[0].draft`) を指し、
残りの人数は今日の一手に含めないと添える。対象が無ければ
「今日の一手: なし」と出す。送信は本人の承認後。声かけ後の
記録欄も添える (JSON では `record_after_outreach`)。返信が
来たら同じ記録の slot 行へ reactions (ok / fix / stop) を
1件、fix のときは fix_kinds (judgment / wording /
unspecified) を分類だけで書き、詰まりが理由なら stuck の
resolved / help_needed と checklist の状態、Day 7/14 期限が
理由なら day7 / day14 (continuing / stopped / undecided) も
書く。自由記述は持たず、無返信は反応に数えず何も記録しない。
記録後は記録パス・`--as-of`・表示言語を引き継ぐ
`partner-kit-check` の1コマンドで確かめる。確認基準も1行
(JSON では `verify_after_recording`) で添え、反応合計と対象
slot 分が記録前から1件増えること、理由ごとに消える条件
(反応ゼロは反応の記録、Day 7/14 期限は continuing /
undecided の記録で消え stopped なら声かけ先自体から外れる、未解決の詰まりは
resolved の記録でのみ消え help_needed のまま残るのは正常)
を示す。理由が全部消えれば声かけ先から外れたことになり、
反応合計が増えていなければ記録漏れと分かる。今日の一手が
未解決の詰まり理由のときは、下書きに添える条件1行
(JSON では `draft_stuck_note`) も出す: 未解決の全てを
resolved と記録すればこの詰まり理由は消え (他の理由が残れば
声かけ先には残る)、一部だけの resolved や help_needed の
記録では残り、無返信では外れない。下書き本文にも、全て
解消していればこの詰まりの確認を繰り返さず、一部だけ解消・
まだ支援が要る場合は残る分だけ確認を続ける旨を入れる。
今日の一手が
Day 7/14 期限理由のときは、下書きに添える条件1行
(JSON では `draft_milestone_note`) も出す: continuing /
undecided を記録すればこの期限理由は消え (他の理由が残れば
声かけ先には残る)、stopped を記録すれば理由によらず声かけ先
自体から外れ、無返信では外れない。下書き本文にも、継続・
未定ならこの期限の確認を繰り返さず、停止なら以降の声かけを
しない旨を入れる。今日の一手が反応ゼロ理由のときは、下書きに
添える条件1行 (JSON では `draft_zero_reaction_note`) も出す:
返信を反応として1件記録すればこの反応ゼロ理由は消え (他の
理由が残れば声かけ先には残る)、無返信では外れず声かけ自体は
反応に数えない。下書き本文 (統合・反応ゼロ単独とも) にも、
返信をもらえれば反応として記録しこの反応ゼロの確認は
繰り返さない旨を入れる。今日の一手の理由が複数併存するときは、
下書きで触れる理由の順番を未解決の詰まり→Day 7/14 期限→
反応ゼロの1つだけに絞って1行 (JSON では
`draft_reason_order`) で出し、下書き本文の並びもこの順番に
そろえる (別の順番は使わず、理由が1つだけのときは出さない)。
順番どおり送った後の記録確認1行 (JSON では
`draft_reason_order.verify_after_recording`) も出し、理由ごとに
記録して消えた場合に残る理由を元の順番の位置つきで並べる
(残りを詰め直さない)。stopped の記録では残りの位置によらず
声かけ先自体から外れ、全部消えれば声かけ先から外れる。
今日の一手の
対象が無ければ、次の声かけ候補ができる条件を1行
(JSON では `next_outreach_condition`) で出す。日付で入る
のは反応ゼロ7日と Day 7/14 期限の確認窓 (期限2日前) で
最も早い日と理由・人数を示し、未解決の詰まりは記録された
時点で候補になる。日付の候補が無ければその旨、stopped
済み・未開始だけなら新しい partner の開始が要る旨を出す。

声かけ先は、未解決の詰まり・Day 7/14 期限 (期限切れ・当日・
2日以内)・反応ゼロ7日以上を slot ごとに1件へ統合した一覧
(JSON では `outreach_queue`) でも、本文の冒頭に優先順で出す。
優先は支援要の詰まり→期限切れ→当日期限/詰まり→反応ゼロ→
近日期限で、同順位は理由が多い・失った分数が多い・期限が
古い・反応ゼロが長い順。同じ partner への理由は1行に並び、
各件に理由 (詰まりの次の一手・期限・反応ゼロ) を1通に
まとめた声かけ下書きが slot つきで添う (JSON では各件の
`draft`) ため、声かけは1回で済む。本文に slot・開始日は
入れない (期限日と開始からの日数は入れる)。stopped 済みへは作らず、
対象が無ければ「なし」と出す。送信は本人の承認後。

partner から受け取った `weekly-summary --json` の集計 (分類・
件数・日付のみ) は、手で数え直さず転記する。fix の内訳
(判定 / 文面 / 未分類) も一緒に保存され、`partner-kit-check`
では partner 横断の内訳を誤報率と並べて出す。内訳の無い
旧集計は fix 全件を未分類として保存し、分類済みの記録へ
重ねる場合は止まる。加算ではなく
期間集計への置換なので、同じ集計を重ねても件数は増えず、
ok→stop の訂正も通る。合計が減る集計・開始日を覆わない
期間・内訳と食い違う集計は止める。元の記録は書き換えず、
転記後は新しいファイルへ 0600 で書く:

    orina partner-kit-transcribe --file partner-kit.json --slot p1 --weekly weekly.json --out partner-kit2.json

成功表示には、元の記録ではなく転記先 (`--out` のファイル) を
指す `partner-kit-check` の1コマンドが添うので、そのまま打って
転記後の集計を確認する (検証のみで送信はしない)。
台帳チェーンが切れている導入先では `partner-kit-transcribe` は
転記ファイルを作らず、終了コード1で止まって先に実行する
`verify` の1コマンドだけを出す。

Day 7 / 14 の確認リマインドは、記録の開始日から期限
(開始+7日 / +14日) を計算して下書きを作る。出すのは匿名
スロットと期限だけで、期限切れ・当日・2日以内 (変更可) の
未記録の節目だけを、partner ごとに最初の1件だけ出す。
day7 で stopped の partner へ day14 は出さない。
`partner-kit-check` の本文と JSON (`milestone_due`) にも、
同じ判定で期限切れ・当日・2日以内の未記録の件数
(day7 / day14 別、slot と期限つき) が併記され、対象が
あれば記録ファイルを指す `partner-kit-reminders` の
1コマンドが添う。対象が無ければ「なし」と出す。下書きのみで
送信はせず、送信は本人の承認後:

    orina partner-kit-reminders --file partner-kit.json

台帳チェーンが切れている導入先では `partner-kit-reminders`
は確認リマインドの下書きを作らず、終了コード1で止まって
先に実行する `verify` の1コマンドだけを出す。

巡回へ記録を渡すと、分類ごとの最新記録からバックアップの
最終成功が24時間超と記録上確定する場合と、復元テストの
四半期期限 (最終合格+92日) が7日以内に来る・期限切れ・
合格記録が無い場合に所見として案内する。読み取りのみで、
記録が読めない・経過が未記録の場合は確認不能として出す
(読めない記録の確認不能は鮮度と期限で二重に出さない)。
所見が無いことは現在も24時間以内である証明ではない。
バックアップや復元の実行は承認後:

    orina patrol --restore-record restore-record.json

巡回へ失効先インベントリを渡すと、失効済み以外の entry の
確認が90日超古い・未確認・読めない場合に所見として案内する。
読み取りのみで、所見が無いことはインベントリが漏れなく
完全である証明ではない。失効・差し替えの実行は承認後:

    orina patrol --revocation-inventory revocation.json

`--tailnet` を付けると、tailnet端末の新規参加・消滅に加え、
到達範囲 (共有端末・出口ノード候補・使用中の出口ノード・
サブネット経路を広告する端末) の増減もベースラインと比べて
所見にする。状態ファイルには端末識別子のハッシュと分類ごとの
件数だけが残り、ホスト名・IP・経路は残らない。変化は確認して
`--accept-tailnet-changes` で受け入れるまで毎回出る。
`tailscale status --json` が使えないクライアントでは表示形式
(`tailscale status`) を読む経路へ落ち、端末の新規参加・消滅
だけを見る。その形式では到達範囲を観測できないため、0件とは
扱わない。読み取り形式がベースラインと違う場合は増減とは
扱わず確認不能の所見を出し、確認して
`--accept-tailnet-changes` で受け入れるまで残る。ACLその
ものは `tailscale status` から読めないため、管理画面での確認が
別に要る。共有・経路承認・ACLの変更は承認後:

    orina patrol --tailnet

未反応の boundary / deny / unknown (判定不明) から Discord
通知の下書きを作る。判定が読めない観測も unknown として
未反応に残り、反応で消せる (誤報率の分母は boundary のまま)。
下書きだけで送信はしない。未反応が無ければ通知文は作らない。
復元テスト記録・失効先インベントリを渡すと、復元期限・失効先
確認の古さ等の保守要対応を併記し、要対応だけでも下書きを作る
(読み取りのみ。復元・失効・送信は承認後)。
反応済みと、繰り返しの巡回所見はまとめて除く。事故の兆候に
当たる所見には、事故対応プレイブック
(`docs/orina-incident-playbook.md`) の該当場面への案内が付く。
案内は診断ではなく確認順序の提示で、更新待ち等の保守の所見には
付けない。保守要対応の失効手順不明だけは場面5 (失効手順が不明)
へ案内するが、事故の確定とは書かない (失効・送信は承認後)。
案内する場面の見出しは日英とも各プレイブックの実在する見出しと
一致し、保守所見はこの場面5を除いて事故場面へ寄せない。
場面3 (連絡不能)・場面4 (バックアップ復旧)・誤報の節へは
所見だけでは案内しない。案内行は所見一覧と保守行の後、
承認フッターの直前に1行だけ置く。
下書きがあるときだけ事故対応演習 (合成トレース) の場面別結果と
場面別違反も分類と件数だけで併記し、合成での合格を実地演習の合格とは
書かない。演習の結果だけでは下書きを作らない。

    orina notify-draft
    orina notify-draft --lang en
    orina notify-draft --restore-record restore.json --revocation-inventory revocation.json

`notify-draft` の表示には、Discord / LINE 経路ごとに送れる形か
どうかも併記する (JSON では `delivery`)。不足は項目名と状態
(未設定・形違い等) だけで、値・設定パスは出さない。両方が
送れる形でも1回の送信は指定した1経路だけで、送れる経路が
無ければ `notify-check` へ案内する。下書き本文と
`draft_sha256` には含めず、この表示自体は送信しない。
下書きがあり送れる形の経路があるときは、承認後に使う
`notify-send` の形を経路ごとに `draft_sha256` つきで添える
(JSON では `delivery.approved_send_commands`)。保守要対応
だけの下書きでも同じで、その場合は反応コードが無く
`react` 不要・再通知の予定も無いことを明記する (JSON では
`delivery.approved_send_maintenance_only` が true、
`approved_send_reaction_code` と
`approved_send_renotify_scheduled` が false)。明示した
`--config` / `--ledger` と下書きに効く指定 (`--limit`・保守
記録・言語、空白入りは引用) を引き継ぐので、そのまま打てる。
ただし下書きそのものを承認するまでは打たず、確認・承認
なしでは送れない。ready な経路が2つあるときは、初回送信は
どちらか1経路だけに絞る提示を添える (JSON では
`delivery.approved_send_first_send_selection`)。両経路への
同時送信は初回に含めず、もう一方は初回の承認に含めない。
選んだ経路で届いたことを確かめてから、必要なら改めて
承認する。ready な経路が1つだけのときは、もう一方を
初回送信にも初回の承認にも含めず、設定した後に改めて
承認してから送る提示を添える (JSON では
`delivery.approved_send_single_ready_channel`)。
承認後コマンドがあるときは、送信後に届いたことを確かめる
確認欄 (送った経路・届いたか・確認時刻) も添える (JSON では
`delivery.approved_send_delivery_confirmation`)。届いたと
記録した場合はその経路だけを初回完了とし、もう一方は初回
完了にも初回の承認にも含めず、必要なら改めて承認してから
送る (JSON では `arrival_outcome`)。その改めての承認提示は
もう一方の1経路だけに出し、届いた経路は含めない (もう一方が
未設定なら設定後にその1経路だけ。JSON では
`arrival_outcome.when_arrived.
other_channel_reapproval_presentation` の
`by_arrived_channel`)。届いていない記録では
どの経路も初回完了にせず、もう一方の承認提示も出さない。届いて
いなければ再送せず、明示した置き場を引き継ぐ
`notify-check` で設定確認へ戻り、設定を直した後の再送は
初回の承認に含めず改めて承認する。
ready でない経路・下書きなしでは出さず、
再通知が上限まで送り切った集合では打っても送れないため
理由だけを出し、`approved_send_renotify_scheduled` も
false にする (判定不明だけの未反応でも boundary と同じ
集合として承認後コマンドと再通知予定を出す)。間隔内は
次に送れる時刻を添え、
`--force-renotify` は付けない。
逆に下書きがあるのに送れる形の経路が無いときは、明示した
置き場 (`--config` / `--ledger` / `--state` / `--baseline`、
空白入りは引用) と表示言語を引き継ぐ `notify-check` の
1コマンドを添える (JSON では `delivery.notify_check_command`)。
診断は読み取りのみで値・送信先は出さず、送信先設定と
初回送信は本人の承認後。下書きが無い・送れる経路がある
ときは出さない。
逆に送れる形 (ready) でも未反応が0件で下書きも無ければ、
送るものが無いため合成・テスト送信はせず、実 boundary /
deny が記録されるまで初回送信を待つ形と、明示した置き場を
引き継ぐ `check` の1コマンド・定期実行の継続を明示する
(JSON では `waiting_for_boundary`、
`synthetic_test_send: false`。`notify-check` / `doctor` と
同じ形)。保守要対応だけの下書きがある・未反応がある・
ready でないときは出さず、実送信は本人の承認後で表示自体は
送信しない。

下書きを実際に送る場合は、Discord なら送信先 webhook URL を
設定 `discord_webhook_url` か環境変数
`ORINA_DISCORD_WEBHOOK_URL` に、LINE ならチャネルアクセス
トークンと送信先ID (userId / groupId / roomId) を設定
`line_channel_access_token` / `line_to` か環境変数
`ORINA_LINE_CHANNEL_ACCESS_TOKEN` / `ORINA_LINE_TO` に置き、
`--channel line` を付ける (設定ファイルは0600。URL・トークン・
送信先IDは秘密情報として扱い、画面や台帳へ出さない)。
`notify-send` は
`--confirm-send` が無ければ件数だけ出して送らない。送るときは
`notify-draft` で内容を確認し、表示された `draft_sha256` を
`--draft-sha256` に付ける。確認後に下書きが変わっていたら
古い承認では送らない。送信は台帳へ intent / done で残り
(本文はハッシュ、送信先は指紋だけ)、台帳へ書けなければ
送らない。メンションは無効化して送り、配達確認が取れるまで
待つ。LINE は固定の Messaging API push へ送り、再試行でも
同じ retry-key を使って二重配達を防ぐ。送信に失敗したら
分類 (認証・送信先不明・レート制限・サーバー側・通信失敗・
設定・下書き等) と、そのまま時間を置いて再試行してよいか、
次の一手を出す。認証・送信先不明は直すまで再試行せず、
レート制限・サーバー側・通信失敗だけ時間を置いて再試行する
(通信失敗は届いた可能性もあるため送信先を確認してから)。
再試行してよい分類の失敗表示には、同じ経路へ同じ
`draft-sha256` のまま1回だけ再送する手順と、そのまま打てる
コマンドを添える (レート制限は待ち時間の目安つき)。下書きが
変わっていて一致しなければ送らず、`notify-draft` で確認し直して
新しい承認を取る。直すまで再試行しない分類には再送コマンドを
出さない。分類・再試行可否・試行回数は台帳の failed 行にも残る。
送信先の設定と
初回送信は本人の承認後に行う。送信先を置いたら、送る前に
`notify-check` で自己診断する。送信はせず、項目ごとの形と不足、
取得元 (環境変数が設定ファイルより優先される)、設定ファイルの
権限だけを出し、値・長さ・指紋は出さない。権限が広すぎる
場合は `doctor` と同じく、そのまま打てる
`chmod 600 <設定パス>` を添える (JSON では `chmod_command`。
実行は本人が行い、`notify-check` 自体は変更しない)。形の違う環境変数が
正しい設定を隠している場合や、設定ファイル自体が読めない場合も
不足として出す。Discord / LINE の両方が送れる形でも、1回の
`notify-send` で送るのは `--channel` で指定した1経路だけ
(既定 discord) で、もう一方へは送らない。両方へ送るには
channel を変えて別々に承認・送信する。この点は `notify-check`
と `doctor` の表示 (JSON では `both_channels_ready` /
`send_scope` / `default_send_channel`) でも明示する。両経路
そろえば不足は無く (JSON では `blockers` が空)、片方だけ
欠ける場合は不足項目を `blockers` と経路表示で区別するが、
ready な1経路で送れるため、もう一方の設定を次の一手
(`next_actions` の `set_or_fix:`) にはしない。台帳の
チェーン検証が失敗する間は、設定がそろっていても送信可能とは
出さず (終了コード1、経路ごとの設定のそろいだけを表示)、
初回送信の手順も出さず、次は `orina verify` だけにする。
設定ファイル内の `ledger` 指定先が壊れている場合も、既定台帳が
正常であることを理由に送信可能とは出さない。
送れる形 (ready) で未反応の boundary / deny / unknown があるときは、
件数と、明示した置き場 (`--config` / `--ledger` / `--state` /
`--baseline`。空白入りは引用) と表示言語を引き継ぐ
`notify-draft` の1コマンドを出す (JSON では `pending_review`)。
下書きの確認のみで値・送信先は出さず、実送信は本人の承認後。
未反応0件・件数不明・ready でなければ出さない。
ready な経路が1つも無いときは、設定する1経路 (明示指定が
あればその経路、無ければ既定 discord) だけを、その経路の
不足項目つきで提示する (JSON では
`first_channel_setup_presentation`)。もう一方は設定の承認に
含めず、値の入力は本人のみで表示しない。設定の承認は初回
送信の承認ではなく、設定後にその1経路の `notify-check` で
ready を確かめてから下書き確認と初回送信の承認を改めて取る。
ready な経路があるときと設定ファイルが読めないときは出さない。
`notify-check` へ `--restore-record` / `--revocation-inventory`
を渡すと保守記録を読み取りだけで見て、ready・未反応0件でも
保守要対応だけの下書きがあれば「送る下書きは無い」とは言わず、
初回送信の対象へ自動では含めないことと、含める (記録を引き継ぐ
`notify-draft` で確認し承認後に1経路だけへ送信。反応コードは
無く `react` 不要、再通知の予定も無い) / 含めず実 boundary /
deny を待つ (合成・テスト送信はせず `check` 継続) の選択を
分けて出す (JSON では `maintenance` と
`maintenance_only_review`、`included_in_first_send_by_default`
は `false`)。渡していない保守分類は未測定として分け、要対応
なしとは言わない。未反応があるときの下書き確認と初回送信手順の
コマンドにも同じ記録指定を引き継ぐ。
`notify-send` 自体も、確認なし表示で送る経路だけと
`--channel` 付きの送信案内を出し、送信結果では送った
(失敗時は試行した) 経路だけともう一方へは送っていない
ことを明示する。送信成功時は、送った経路で届いたか確かめる
到着確認と、通知本文の各行の8字コードで1件ずつ
`react <8字コード> ok|fix|stop` する打ち方 (明示した
`--config` / `--ledger` を引き継ぐ。`fix` のときは
`--fix-kind judgment|wording` も付け、`ok` / `stop` には
付けない) を添える。通知に入らなかった分は本文にコードが
無いためこの通知では反応できず、載った分へ反応した後に
`notify-draft` で残りを確認する形も示す。未反応が無い
保守のみの送信は反応コードが無く `react` 不要と出す。
あわせて、反応が無ければ次回
再通知がいつ以降か (今回から24時間後) と、今回を数えた
送信回数・残り回数も添える (次回も承認が要り、自動では
送らない)。上限3回に達した回は次回時刻を出さず、集合が
変わるまで通知が来ないと明示する。未反応が無い保守要対応
だけの送信は再通知の予定が無いと出し、指紋の無い旧送信が
ある場合は残りが実際より少ない可能性があると分けて書く。
下書きが無いときはどちらへも送っていないと出す。
送れる形 (ready) のときは、初回送信の手順も順番つきで出す
(JSON では `first_send_procedure`): 1) `notify-draft` で本文と
`draft_sha256` を確認する (下書きが無ければ送るものは無い。
`--limit` 等を変えたら送信でも同じ指定にする) 2) 確認した本文
そのものを本人が承認する (下書きが変われば確認し直して新しい
承認を取る) 3) ready な経路のうち1つだけへ、確認した
`draft_sha256` を付けて `--channel` 指定で送る (ready でない
経路の送信コマンドは出さない) 4) 届いたことを送信先で確かめ、
通知内の8字コードで `react` し、`notify-draft` で未反応が
減ったか確かめる。設定の権限が広い場合は `chmod 600` が手順の
先頭に来る。明示した `--config` / `--ledger` と表示言語は
手順のコマンドへ引き継ぐ。ready でなければ手順は出さない
(JSON では `null`)。ready でも未反応の boundary / deny / unknown が
0件なら、送る下書きは無いため合成・テスト送信はせず、実
boundary / deny / unknown が記録されるまで初回送信を待つ形と、明示した
置き場 (`--config` / `--ledger` / `--state` / `--baseline`) を
引き継ぐ `check` の1コマンドを出す (JSON では `pending` と
`waiting_for_boundary`、`synthetic_test_send` は `false`。
取得先が journal でなければ `init` / `check` で使った
`--log` 等を付ける)。台帳を確認できず未反応件数が不明な
ときは0件とは言わず、待つ形も出さない。診断自体は送信せず、
初回送信は承認後。
送れる形なら終了コード0、不足があれば1:

    orina notify-check
    orina notify-check --channel line --json
    orina notify-send
    orina notify-send --confirm-send --draft-sha256 <draft_sha256>
    orina notify-send --channel line --confirm-send --draft-sha256 <draft_sha256>

直近7日の観測を前期間と比べた週次サマリを作る。boundary / deny・
反応・新しいルール・未反応の残りのどれも無い静かな週は作らない。
生成だけで送信はしない。復元テスト記録を渡すと、バックアップ
鮮度 (記録上24時間超・確認不能の分類) と復元テストの四半期期限
(期限切れ・合格記録なしの分類と次回期限) を併記し、鮮度の古さ・
確認不能・期限切れは静かな週でも変化として扱う。記録は読み取り
専用で、読めない場合は確認不能と出す。失効先インベントリを渡すと、
確認の古さ (90日超・未確認・未来の日付) と失効手順不明を分類と
件数だけで併記し、古さ・未確認・手順不明・読めない場合は静かな
週でも変化として扱う (読み取りのみ。entry_id・パス・値は出さず、
渡さなければ未測定。失効・差し替えは実行しない)。事故対応演習の
場面別結果と場面別違反 (合成トレース) も分類と件数だけで併記し、
場面別違反の集計が無い旧い集計は未測定として0件と偽らず、合成での
合格を実地演習の合格とは書かない。演習だけでは静かな週を起こさない。
boundary への反応は、SSH接続元と巡回所見のどちらも
ok / fix / stop の内訳と期間の誤報率へ数え、
同じ所見への訂正は最新申告だけを数える。反応10件以下では誤報率を
出さず、下限までの残り件数を示す。未反応は件数だけでなく
boundary / deny 別の最古経過日数も出し、再通知と打ち切りの
判断材料にする。記録時刻が読めない・未来の分は経過日数を
確定せず、時刻不明の件数を併記する。今の未反応集合への通知
状態 (未送信・間隔待ち・再通知可・打ち切り済み) も古さと
並べて出し、打ち切り後は集合が変わるまで待っても通知が来ない
ことを明示する (JSON では `pending_renotify`、指紋は出さない)。
効果指標の前期間差分 (JSON では `effectiveness_delta`) も併記する。
未対処件数は今と期間開始時点 (時刻が読める行だけで再構成) の差、
反応件数は今期間と前期間の差で、時刻不明・未来の boundary / deny・
反応行がある間は未対処の前期間末を未測定として差分を出さない。
検知ドリルは合成と明記して今の検知率・誤報率だけを出し、前期間の
記録が無いためドリル差分は未測定とする。partner の転記では形と
算術だけを確かめ、差分が食い違う集計は止める。台帳の verify が
失敗する場合は誤報率を確定表示せず、設定を引き継いだ
`orina verify` を先に出す。設定ファイル内の ledger 指定先が
壊れている場合も、既定台帳が正常でもその正常さで集計を出さず
同じく止める。

    orina weekly-summary
    orina weekly-summary --lang en
    orina weekly-summary --restore-record restore-record.json
    orina weekly-summary --revocation-inventory revocation.json

集計特徴量と反応ラベルを CSV へ書き出す (Colab での実データ測定用)。
入るのは接続元ハッシュ・集計件数・時刻帯・判定・反応だけで、
生IP・ユーザー名・ログ本文は含まない。反応 ok はラベル0、
fix / stop はラベル1、無反応と allow は未ラベル (空欄)。
deny と判定不明の観測が混ざった場合は全体を止めて分類と
件数だけを出し、部分CSVは作らない。台帳の verify が失敗する
場合も、壊れた行より前の観測だけを出さず全体を止め、
設定を引き継いだ `orina verify` を先に出す。設定ファイル内の
ledger 指定先が壊れている場合も、既定台帳が正常でもその観測を
正常な集計として出さず同じく止める。
書き出しだけで、Drive への配置や送信はしない。

    orina export-csv --out aggregates.csv

観測・allow / boundary / deny / unknown・未反応の残り・誤報率を、静的 HTML 1枚の
ローカルダッシュボードにする。サーバーは立てず、外部リソースも
読み込まず、公開・送信もしない。表示は分類・件数・task_id だけで、
誤報率は反応10件以下では非表示。期間内・全期間の ok / fix / stop
内訳も併記する。未反応は boundary / deny / unknown (判定不明) 別の最古経過日数と
各件の経過日数も出し、時刻が読めない・未来の分は不明とする。
今の未反応集合への通知状態も古さと並べて出し、再通知が
打ち切り済みなら集合が変わるまで待っても通知が来ないと明示
する (集計が無い旧い形は未測定)。
書き出しは0600で上書きしない。
復元テスト記録と失効先インベントリを渡すと、バックアップ鮮度・
復元テスト期限と失効先確認の古さ・失効手順不明を分類と件数だけで
併記する (読み取りのみ。渡さなければ未測定、読めなければ確認不能。
復元・失効の実行はしない)。`--lang en` で同じ集計を英語表示に
でき、分類と件数のみで未測定と確認不能を区別する。事故対応演習
(合成トレース) の場面別結果と場面別違反も分類と件数だけで併記し、
場面別違反の集計が無い旧い集計は未測定として0件と偽らず、合成での
合格を実地演習の合格とは書かない (対処は実行しない)。
設定ファイル内の ledger 指定先が壊れている場合も、既定台帳が
正常でもその正常さで誤報率入りの HTML を作らず、設定を
引き継いだ `orina verify` を先に出す (`--out` も作らない)。

    orina dashboard --out dashboard.html
    orina dashboard --lang en --out dashboard.html
    orina dashboard --restore-record restore.json --revocation-inventory revocation.json --out dashboard.html

効果指標のスナップショットを1画面に出す。未対処の所見と
滞留日数、実反応と実誤報率 (反応10件以下では非表示) を台帳の
読み取りだけで出す。未対処件数は巡回所見のルール分類と照合し、
巡回以外 (SSH接続元) の混在・ルール分類不明・繰り返しの集約で
分類合計や記録回数と食い違う場合は理由を1行で添える
(`pending_reconciliation`、対処は本人の承認後)。未対処は分類ごとに
対処準備済み・本人判断待ち・受け入れ候補 (受け入れ済みではない) へ
分け (`pending_triage`)、次に承認提示するのは対処準備済みの先頭
1分類だけとし、残りは同じ承認に含めない。鮮度内で提示可のときは
その1分類だけの承認文を残りの分類を含めずに出し
(`next_approval.approval_draft`、文面だけで送信・実行はしない)、
承認文には使える期限時刻 (巡回時刻+2時間、
`presentable_until` と残り秒数) を添え、過ぎたらその文面を
使わず巡回で読み直して提示し直す。鮮度切れでは承認文を出さない。提示できるのは直近巡回
(`patrol-last.json` の巡回時刻) が2時間以内のときだけで、巡回時刻が
時計ずれ許容 (300秒) 以内の未来なら、時計が進んでいた巡回として
提示可にし、期限は巡回時刻+2時間へ延ばさず今+2時間までとする
(`freshness.within_clock_skew`)。2時間超古い・巡回時刻が未測定・
許容を超える未来の時刻ではまだ提示せず、次の手は
明示した置き場を引き継ぐ読み直す巡回1コマンドだけを出す
(`next_approval.reread_next_step`、提示・対処は含めず、読み直して
鮮度内になってから改めて提示判断。普段 `patrol` に取得先指定を
付けている場合は同じ指定を付ける。`next_approval.freshness`、
未知の分類と巡回以外は
本人判断待ち)。対処承認の提示が無くても未反応があれば、
反応コードを確認する `notify-draft` の1コマンド (明示した置き場を
引き継ぐ) と、同じ置き場を引き継ぐ `react` の打ち方を併記する
(素の react は既定台帳を見るため明示した置き場では使わない)
(`pending_triage.reaction_next_step`、下書きのみで送信しない)。
合成ドリルの検知率・誤報率は合成と明記して
区画を分ける (`--no-drill` で合成区画も未測定にできる)。
巡回は実行せず、`orina patrol` が台帳の隣へ残した直近巡回の
記録 (`patrol-last.json`、step 名・取得失敗件数・例外の型名だけ)
を読み取り、巡回カバー範囲を巡回時刻つきで実測として出す。
取得失敗や例外のあったステップは劣化として数え、記録が無ければ
未測定のままにする。Lynis / Atomic Red Team は未測定と出す。台帳が無くても作らず、チェーンが
切れていれば数字を出さず止まる。設定ファイル内の ledger
指定先が壊れている場合も、既定台帳が正常でもその正常さで
誤報率を確定表示せず、設定を引き継いだ `orina verify` を
先に出す。送信・対処はしない。
`--lang en` で同じ集計を英語表示にできる。

    orina metrics
    orina metrics --lang en
    orina metrics --no-drill

`--json` を受ける `orina` サブコマンドは次のものだけである。

    orina schedule-draft --json
    orina doctor --json
    orina drill --json
    orina incident-drill --json
    orina revocation-template --json
    orina revocation-check --file revocation.json --json
    orina restore-record-template --json
    orina restore-record-check --file restore-record.json --json
    orina restore-test-plan --json
    orina partner-kit-template --json
    orina partner-kit-check --file partner-kit.json --json
    orina partner-kit-reminders --file partner-kit.json --json
    orina notify-draft --json
    orina notify-check --json
    orina weekly-summary --json
    orina dashboard --json
    orina metrics --json

他の `orina` サブコマンドには `--json` の形が無い。`--json` を
付けても表示形式が変わるだけで、送信・公開・復元・失効はしない。
この一覧は上の `rusuban` 側 report / benchmark のJSONとは別である。

## 設定

設定は JSON 1枚 (`~/.orina/config.json`)。雛形を作る。

    orina init-config

台帳チェーンが切れている (`orina verify` が失敗する) 導入先では、
`init-config` は設定の雛形を作り直さず、終了コード1で止まって
先に実行する `verify` の1コマンドだけを出す。既存設定の `ledger`
指定先が壊れている場合も、既定台帳が正常でも上書きせず同じく
`verify` を先に出す。

自分の端末を登録すると、普段のログインは allow になり、
知らせは異常だけになる。

    {
      "ledger": "ledger.jsonl",
      "state": "guardian-state.json",
      "baseline": "guardian-baseline.json",
      "known_sources": ["100.64.0.10"],
      "known_fingerprints": ["SHA256:..."],
      "off_hours": [],
      "windows_hosts": [
        {"label": "lenovo", "ssh": "user@100.x.x.x",
         "known_hosts": "~/.ssh/known_hosts_example"},
        {"label": "fmv", "ssh": "user@100.x.x.x",
         "known_hosts": "~/.ssh/known_hosts_fmv",
         "proxy": "python3 /path/to/ts_proxy.py %h %p",
         "identity": "~/.ssh/id_ed25519",
         "expected_offline": true}
      ]
    }

相対パスは設定ファイルの場所を基準に解決する。置き場は
環境変数 `ORINA_HOME`、設定ファイルは `--config` で
変えられる。未知のキー・型違い・重複キーのある設定は
止まる (黙って無視しない)。

`windows_hosts` は名前つきの複数 Windows 機で、`orina check`
(認証ログ取り込み) と `orina patrol` (SSH設定・Windows Update
巡回) の両方が全機体を対象にする。台帳と報告へ出るのは
`label` だけで、接続先は設定ファイルの中だけに置く。停止中が
想定内の機体は `expected_offline: true` とすると到達不能でも
知らせず飛ばし、それ以外の到達不能は boundary になる。1台が
落ちていても他の機体の取り込み・巡回は続く。定期チェックは
設定を置いたうえで `orina check` と `orina patrol` を回すだけで
全機体が対象になる。

## 判定

- 既知の接続元か既知の鍵指紋は allow
- 未知の接続元からの成功、初出、失敗の急増、
  時間外の成功は boundary
- boundary は記録と知らせまで。遮断はしない

誤報率は反応が10件を超えるまで表示しない。
