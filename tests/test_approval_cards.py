import os
import stat
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from rusuban import approval_cards, gate, ledger, policy, policy

JST = timezone(timedelta(hours=9))
NOW = datetime(2026, 12, 9, 19, 0, tzinfo=JST)


def send_op(target="user-1", payload="こんにちは"):
    return gate.Operation(action="external_send", scope=target,
                          target=target, payload_text=payload)


class ApprovalCardsTest(unittest.TestCase):
    def setUp(self):
        self.cards = approval_cards.ApprovalCards()

    def request(self, op=None, **kw):
        kw.setdefault("summary", "案内文の送信")
        kw.setdefault("reason", "本人が依頼した連絡のため")
        kw.setdefault("requested_by", "rusuban")
        kw.setdefault("now", NOW)
        return self.cards.request(op or send_op(), **kw)

    def test_card_shows_action_destination_grounds_and_rollback(self):
        card = self.request(evidence=["ledger:12"], reversible=True,
                            rollback_plan="送信を取り消して訂正文を送る")
        text = approval_cards.ApprovalCards.render(card)
        for phrase in ("作用: external_send", "宛先: user-1",
                       "根拠: 本人が依頼した連絡のため",
                       "R-EXTERNAL", "証拠: ledger:12",
                       "巻き戻し可能: 送信を取り消して訂正文を送る",
                       "承認 / 却下"):
            self.assertIn(phrase, text)
        self.assertNotIn("こんにちは", text)  # 生文は残さない

    def test_irreversible_is_stated(self):
        card = self.request()
        self.assertIn("巻き戻し不可",
                      approval_cards.ApprovalCards.render(card))

    def test_reversible_requires_rollback_plan(self):
        with self.assertRaises(ValueError):
            self.request(reversible=True)

    def test_deny_action_gets_no_card(self):
        op = gate.Operation(action="policy_change", scope="policy")
        with self.assertRaises(PermissionError):
            self.request(op)

    def test_allow_action_needs_no_card(self):
        op = gate.Operation(action="draft", scope="memo")
        with self.assertRaises(ValueError):
            self.request(op)

    def test_destination_and_grounds_are_required(self):
        with self.assertRaises(ValueError):
            self.request(gate.Operation(action="external_send"))
        with self.assertRaises(ValueError):
            self.request(reason=" ")

    def test_duplicate_pending_returns_existing(self):
        first = self.request()
        second = self.request()
        self.assertEqual(first.id, second.id)
        self.assertEqual(len(self.cards.pending(now=NOW)), 1)

    def test_duplicate_approved_returns_existing_no_new_card(self):
        # 承認済み未消費があるとき request は新 pending を
        # 重ねず既存承認を返す
        first = self.request()
        self.cards.approve(first.id, approver="owner", now=NOW)
        second = self.request()
        self.assertEqual(second.id, first.id)
        self.assertEqual(second.status, "approved")
        self.assertEqual(self.cards.pending(now=NOW), [])
        self.assertEqual(
            self.cards.summary(now=NOW)["counts"]["total"], 1)

    def test_request_after_consumed_or_rejected_makes_new_pending(self):
        consumed = self.request()
        self.cards.approve(consumed.id, approver="owner", now=NOW)
        self.cards.consume(consumed.id, send_op(),
                           consumer="gate", now=NOW)
        again = self.request()
        self.assertNotEqual(again.id, consumed.id)
        self.assertEqual(again.status, "pending")
        self.cards.reject(again.id, approver="owner",
                          reason="宛先が違う", now=NOW)
        third = self.request()
        self.assertNotIn(third.id, (consumed.id, again.id))
        self.assertEqual(third.status, "pending")

    def test_request_after_approved_expires_makes_new_pending(self):
        first = self.request(ttl_seconds=60)
        self.cards.approve(first.id, approver="owner", now=NOW)
        later = NOW + timedelta(seconds=61)
        # 期限切れ承認は approved_for でも返さず expired へ落とす
        self.assertIsNone(self.cards.approved_for(send_op(), now=later))
        self.assertEqual(self.cards.get(first.id).status, "expired")
        second = self.request(now=later)
        self.assertNotEqual(second.id, first.id)
        self.assertEqual(second.status, "pending")

    def test_request_blocked_while_effect_uncertain_held(self):
        # effect_uncertain 保持中は request 経由でも同じ作用の
        # 新カードを作れない (再発行停止の迂回防止)。外部確認で
        # 解いた後は新規 pending を作れる
        card = self.request()
        self.cards.approve(card.id, approver="owner", now=NOW)
        self.cards.consume(card.id, send_op(), consumer="gate", now=NOW)
        self.cards.mark_effect_uncertain(
            card.id, reason_class="timeout", now=NOW)
        with self.assertRaises(PermissionError):
            self.request()
        self.assertEqual(self.cards.pending(now=NOW), [])
        self.cards.resolve_effect_uncertain(
            card.id, confirmed_by="owner", outcome="not_executed",
            confirmation_reason="宛先側記録で未実行を確認", now=NOW)
        again = self.request()
        self.assertNotEqual(again.id, card.id)
        self.assertEqual(again.status, "pending")

    def test_approve_records_only_and_does_not_execute(self):
        card = self.request()
        approved = self.cards.approve(card.id, approver="owner", now=NOW)
        self.assertEqual(approved.status, "approved")
        self.assertFalse(approved.executed)
        self.assertEqual(self.cards.pending(now=NOW), [])

    def test_self_and_requester_cannot_approve(self):
        card = self.cards.request(
            send_op(), summary="案内", reason="依頼のため",
            requested_by="owner", now=NOW)
        for name in ("owner", "rusuban", "agent", ""):
            with self.assertRaises(PermissionError):
                self.cards.approve(card.id, approver=name, now=NOW)
        self.assertEqual(self.cards.get(card.id).status, "pending")

    def test_self_name_variants_cannot_approve(self):
        # 製品名そのもの・全角・区切り違い・役割名でも自己承認に
        # ならない。依頼者名の表記ゆれも同じ人として止める
        card = self.cards.request(
            send_op(), summary="案内", reason="依頼のため",
            requested_by="tanaka", now=NOW)
        for name in ("orina", "orin", "ａｇｅｎｔ", "ai_hayato",
                     "admin", "Ｔａｎａｋａ"):
            with self.assertRaises(PermissionError, msg=name):
                self.cards.approve(card.id, approver=name, now=NOW)
        self.assertEqual(self.cards.get(card.id).status, "pending")
        approved = self.cards.approve(
            card.id, approver="owner", now=NOW)
        self.assertEqual(approved.status, "approved")

    def test_non_string_reason_does_not_mutate_card(self):
        card = self.request()
        with self.assertRaises(ValueError):
            self.cards.approve(card.id, approver="owner",
                               reason=123, now=NOW)
        self.assertEqual(self.cards.get(card.id).status, "pending")

    def test_reject_requires_reason(self):
        card = self.request()
        with self.assertRaises(ValueError):
            self.cards.reject(card.id, approver="owner", reason="",
                              now=NOW)
        rejected = self.cards.reject(card.id, approver="owner",
                                     reason="宛先が違う", now=NOW)
        self.assertEqual(rejected.status, "rejected")
        with self.assertRaises(ValueError):  # 判断済みは再判断できない
            self.cards.approve(card.id, approver="owner", now=NOW)

    def test_expired_card_cannot_be_decided(self):
        card = self.request(ttl_seconds=60)
        later = NOW + timedelta(seconds=61)
        with self.assertRaises(ValueError):
            self.cards.approve(card.id, approver="owner", now=later)
        self.assertEqual(self.cards.get(card.id).status, "expired")
        self.assertEqual(self.cards.pending(now=later), [])

    def test_consume_binds_to_exact_operation_once(self):
        card = self.request()
        self.cards.approve(card.id, approver="owner", now=NOW)
        # 宛先や内容が変わった操作には使えない
        with self.assertRaises(PermissionError):
            self.cards.consume(card.id, send_op(target="user-2"),
                               consumer="gate", now=NOW)
        with self.assertRaises(PermissionError):
            self.cards.consume(card.id, send_op(payload="別の文"),
                               consumer="gate", now=NOW)
        consumed = self.cards.consume(card.id, send_op(),
                                      consumer="gate", now=NOW)
        self.assertEqual(consumed.status, "consumed")
        self.assertFalse(consumed.executed)
        with self.assertRaises(PermissionError):  # 使い回し不可
            self.cards.consume(card.id, send_op(),
                               consumer="gate", now=NOW)

    def test_consume_revalidates_approval_provenance(self):
        # 保存先を手で書き換えた承認済みカードは _decide を
        # 通っていない。自己承認・未来日付の判断・表示欄の
        # 食い違いは、ダイジェストが合っていても消費で止める
        tampers = (
            ("decided_by", "rusuban"),      # 依頼者自身の承認
            ("decided_by", "orina"),        # 製品名義の自己承認
            ("decided_at", "2026-12-09T20:00:00+09:00"),  # 未来
            ("decided_at", "2026-12-09T19:00:00"),         # 時刻帯なし
            ("destination", "user-2"),      # 表示と実行対象の不一致
            ("summary", " "),               # 空の要約
        )
        for field, value in tampers:
            with self.subTest(field=field, value=value):
                self.cards = approval_cards.ApprovalCards()
                card = self.request()
                self.cards.approve(card.id, approver="owner", now=NOW)
                setattr(self.cards._cards[card.id], field, value)
                with self.assertRaises(PermissionError):
                    self.cards.consume(card.id, send_op(),
                                       consumer="gate", now=NOW)
                self.assertEqual(self.cards.get(card.id).status,
                                 "approved")
        # 書き換えていない承認はそのまま消費できる
        self.cards = approval_cards.ApprovalCards()
        card = self.request()
        self.cards.approve(card.id, approver="owner", now=NOW)
        consumed = self.cards.consume(card.id, send_op(),
                                      consumer="gate", now=NOW)
        self.assertEqual(consumed.status, "consumed")

    def test_unapproved_and_expired_approval_cannot_be_consumed(self):
        card = self.request(ttl_seconds=60)
        with self.assertRaises(PermissionError):
            self.cards.consume(card.id, send_op(), consumer="gate",
                               now=NOW)
        self.cards.approve(card.id, approver="owner", now=NOW)
        with self.assertRaises(PermissionError):
            self.cards.consume(card.id, send_op(), consumer="gate",
                               now=NOW + timedelta(seconds=61))
        self.assertEqual(self.cards.get(card.id).status, "expired")

    def test_consume_once_across_instances_sharing_a_file(self):
        # 別プロセス相当: 同じファイルを指す2つの置き場が、どちらも
        # 承認済み状態を読み込んだ後で競合しても消費は1回だけ。
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "cards.json")
            first = approval_cards.ApprovalCards(path)
            second = approval_cards.ApprovalCards(path)
            card = first.request(
                send_op(), summary="案内", reason="依頼のため",
                requested_by="rusuban", now=NOW)
            # second は作成前に開かれているが、読み直して同じ
            # 承認待ちを返し、重複カードを作らない
            dup = second.request(
                send_op(), summary="案内", reason="依頼のため",
                requested_by="rusuban", now=NOW)
            self.assertEqual(dup.id, card.id)
            first.approve(card.id, approver="owner", now=NOW)
            consumed = second.consume(card.id, send_op(),
                                      consumer="gate", now=NOW)
            self.assertEqual(consumed.status, "consumed")
            # first のメモリは承認済みのままだが、再消費できない
            with self.assertRaises(PermissionError):
                first.consume(card.id, send_op(),
                              consumer="gate", now=NOW)
            # 古い状態を持つ側が別カードを足しても、消費済みは戻らない
            other = first.request(
                send_op(target="user-2"), summary="案内",
                reason="依頼のため", requested_by="rusuban", now=NOW)
            reopened = approval_cards.ApprovalCards(path)
            self.assertEqual(reopened.get(card.id).status, "consumed")
            self.assertEqual(reopened.get(other.id).status, "pending")

    def test_persistence_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "cards.json")
            cards = approval_cards.ApprovalCards(path)
            card = cards.request(
                send_op(), summary="案内", reason="依頼のため",
                requested_by="rusuban", now=NOW)
            cards.approve(card.id, approver="owner", now=NOW)
            reopened = approval_cards.ApprovalCards(path)
            loaded = reopened.get(card.id)
            self.assertEqual(loaded.status, "approved")
            self.assertEqual(loaded.effect_digest, card.effect_digest)
            self.assertEqual(reopened.pending(now=NOW), [])

    @unittest.skipUnless(hasattr(os, "mkfifo"), "mkfifo required")
    def test_save_tmp_symlink_does_not_overwrite_other_file(self):
        # 保存の一時名が pid・スレッドID の予測可能な形だと、
        # 先回りで置かれた symlink 経由で台帳等の別ファイルが
        # カード JSON で上書きされ、os.replace でカード置き場
        # 自体がその symlink に化ける。推測できない名で排他
        # 作成するため、予測名の symlink は触られず、通常の
        # 保存と読み戻しは従来どおり通る
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "cards.json")
            victim = os.path.join(tmp, "ledger.jsonl")
            with open(victim, "w", encoding="utf-8") as f:
                f.write("ORIGINAL\n")
            predicted = "%s.%d.%d.tmp" % (
                path, os.getpid(), threading.get_ident())
            os.symlink(victim, predicted)
            cards = approval_cards.ApprovalCards(path)
            card = cards.request(
                send_op(), summary="案内", reason="依頼のため",
                requested_by="rusuban", now=NOW)
            with open(victim, encoding="utf-8") as f:
                self.assertEqual(f.read(), "ORIGINAL\n")
            self.assertFalse(os.path.islink(path))
            reopened = approval_cards.ApprovalCards(path)
            self.assertEqual(reopened.get(card.id).status, "pending")

    def test_non_regular_cards_or_lock_does_not_block(self):
        # 保存先・ロック先が FIFO・デバイス・ディレクトリへ
        # 差し替わっても読み込み・カード作成が止まらず、保存先は
        # 例外文に出ない
        with tempfile.TemporaryDirectory() as tmp:
            fifo = os.path.join(tmp, "fifo.json")
            os.mkfifo(fifo)
            zero = os.path.join(tmp, "zero.json")
            os.symlink("/dev/zero", zero)
            directory = os.path.join(tmp, "dir.json")
            os.mkdir(directory)
            for path in (fifo, zero, directory):
                with self.assertRaises(ValueError) as caught:
                    approval_cards.ApprovalCards(path)
                self.assertNotIn(tmp, str(caught.exception))
            # ロック先だけ FIFO でも、カード作成で止まらず
            # 保存もされない
            path = os.path.join(tmp, "cards.json")
            os.mkfifo(path + ".lock")
            cards = approval_cards.ApprovalCards(path)
            with self.assertRaises(ValueError) as caught:
                cards.request(
                    send_op(), summary="案内", reason="依頼のため",
                    requested_by="rusuban", now=NOW)
            self.assertNotIn(tmp, str(caught.exception))
            self.assertFalse(os.path.exists(path))
            # 通常ファイルへのリンクと、まだ無い保存先は従来どおり
            real = os.path.join(tmp, "real.json")
            with open(real, "w", encoding="utf-8") as f:
                f.write("[]")
            link = os.path.join(tmp, "link.json")
            os.symlink(real, link)
            self.assertEqual(
                approval_cards.ApprovalCards(link).pending(now=NOW), [])
            self.assertEqual(
                approval_cards.ApprovalCards(
                    os.path.join(tmp, "missing.json")
                ).pending(now=NOW), [])


    def test_save_fsyncs_parent_dir_after_replace(self):
        # 本体の fsync と os.replace だけでは差し替えの登録が
        # クラッシュで旧ファイルへ戻り、消費済み承認が復活しうる。
        # replace の後に親ディレクトリを fsync してから返すことと、
        # その固定に失敗したら成功にせず、消費済み状態も戻らない
        # ことを合成カードで確かめる
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "cards.json")
            cards = approval_cards.ApprovalCards(path)
            card = cards.request(
                send_op(), summary="案内", reason="依頼のため",
                requested_by="rusuban", now=NOW)
            cards.approve(card.id, approver="owner", now=NOW)

            events = []
            real_fsync = os.fsync
            real_replace = os.replace

            def recording_fsync(fd):
                kind = ("dir" if stat.S_ISDIR(os.fstat(fd).st_mode)
                        else "file")
                events.append(f"fsync:{kind}")
                return real_fsync(fd)

            def recording_replace(src, dst):
                events.append("replace")
                return real_replace(src, dst)

            with mock.patch.object(approval_cards.os, "fsync",
                                   recording_fsync), \
                    mock.patch.object(approval_cards.os, "replace",
                                      recording_replace):
                consumed = cards.consume(card.id, send_op(),
                                         consumer="gate", now=NOW)
            self.assertEqual(consumed.status, "consumed")
            self.assertEqual(events,
                             ["fsync:file", "replace", "fsync:dir"])

            # 親ディレクトリの固定に失敗した保存は成功にしない。
            # 差し替え自体は済んでいるため、承認は復活しない
            other = cards.request(
                send_op(target="user-2"), summary="案内",
                reason="依頼のため", requested_by="rusuban", now=NOW)
            cards.approve(other.id, approver="owner", now=NOW)

            def failing_dir_fsync(fd):
                if stat.S_ISDIR(os.fstat(fd).st_mode):
                    raise OSError(f"固定失敗 {path}")
                return real_fsync(fd)

            with mock.patch.object(approval_cards.os, "fsync",
                                   failing_dir_fsync):
                with self.assertRaises(OSError) as caught:
                    cards.consume(other.id, send_op(target="user-2"),
                                  consumer="gate", now=NOW)
            self.assertNotIn(path, str(caught.exception))
            reopened = approval_cards.ApprovalCards(path)
            self.assertEqual(reopened.get(other.id).status, "consumed")
            with self.assertRaises(PermissionError):
                reopened.consume(other.id, send_op(target="user-2"),
                                 consumer="gate", now=NOW)

    def test_reconcile_consumed_classifies_without_reviving(self):
        # 消費後に止まった承認を台帳と照合して分類するだけ。
        # 承認の復活・自動再試行の根拠にはしない
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = os.path.join(tmp, "ledger.jsonl")
            decision = policy.evaluate("external_send", "light",
                                       recipient_allowlisted=True)
            cards = {}
            for name in ("done", "no_intent", "intent_only", "mismatch"):
                op = send_op(target=name, payload=name)
                card = self.request(op)
                self.cards.approve(card.id, approver="owner", now=NOW)
                cards[name] = (op, self.cards.consume(
                    card.id, op, consumer="gate", now=NOW))

            def append(name, result, task_id, approver="owner"):
                op, card = cards[name]
                ledger.append(
                    ledger_path, tier="light", source="test",
                    actor="rusuban", action=op.action, decision=decision,
                    input_text=op.payload_text, target=op.target,
                    executor="gate", result=result, task_id=task_id,
                    policy_version=policy.POLICY_VERSION,
                    effect_digest=card.effect_digest, scope=op.scope,
                    detail={"approval_id": card.id,
                            "approval_digest": card.effect_digest,
                            "approver": approver})

            append("done", "intent", "task-done")
            append("done", "done", "task-done")
            append("intent_only", "intent", "task-intent")
            append("mismatch", "intent", "task-mismatch",
                   approver="someone-else")
            # 置き場に無い承認を指す台帳行も要対応として出す
            ledger.append(
                ledger_path, tier="light", source="test", actor="rusuban",
                action="external_send", decision=decision, result="intent",
                task_id="task-unknown",
                detail={"approval_id": "unknown-card",
                        "approval_digest": "x" * 64, "approver": "owner"})

            rows = {r["card_id"]: r
                    for r in self.cards.reconcile_consumed(ledger_path)}
            self.assertEqual(rows[cards["done"][1].id]["state"], "done")
            self.assertFalse(rows[cards["done"][1].id]["needs_attention"])
            self.assertEqual(rows[cards["no_intent"][1].id]["state"],
                             "consumed_no_intent")
            self.assertEqual(rows[cards["intent_only"][1].id]["state"],
                             "intent_only_outcome_unknown")
            self.assertEqual(rows[cards["mismatch"][1].id]["state"],
                             "mismatch")
            self.assertEqual(rows["unknown-card"]["state"],
                             "unknown_or_unconsumed_card")
            for row in rows.values():
                self.assertFalse(row["safe_to_retry"])
            # 照合でカード状態は変わらない (復活しない)
            for _op, card in cards.values():
                self.assertEqual(self.cards.get(card.id).status, "consumed")

    def test_reissue_consumed_makes_new_pending_without_reviving(self):
        # intent無しで止まった消費済み承認は、人の未実行確認つきで
        # 新規 pending へ再発行できる。旧承認の復活・自動実行はしない
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = os.path.join(tmp, "ledger.jsonl")
            op = send_op()
            card = self.request(op)
            self.cards.approve(card.id, approver="owner", now=NOW)
            self.cards.consume(card.id, op, consumer="gate", now=NOW)

            # 確認者・理由が無い、操作が違う場合は再発行しない
            for kw in ({"confirmed_by": "rusuban",
                        "confirmation_reason": "未実行を確認"},
                       {"confirmed_by": "owner",
                        "confirmation_reason": " "}):
                with self.assertRaises((PermissionError, ValueError)):
                    self.cards.reissue_consumed(
                        card.id, op, ledger_path=ledger_path, now=NOW, **kw)
            with self.assertRaises(PermissionError):
                self.cards.reissue_consumed(
                    card.id, send_op(payload="別の内容"),
                    ledger_path=ledger_path, confirmed_by="owner",
                    confirmation_reason="未実行を確認", now=NOW)

            new = self.cards.reissue_consumed(
                card.id, op, ledger_path=ledger_path,
                confirmed_by="owner",
                confirmation_reason="プロセス停止を確認し送信記録なし",
                now=NOW)
            self.assertNotEqual(new.id, card.id)
            self.assertEqual(new.status, "pending")
            self.assertEqual(new.effect_digest, card.effect_digest)
            self.assertIn(f"reissue_of:{card.id}", new.evidence)
            self.assertEqual(self.cards.get(card.id).status, "consumed")
            # 改めて承認するまでは消費できない
            with self.assertRaises(PermissionError):
                self.cards.consume(new.id, op, consumer="gate", now=NOW)
            # 繰り返しても後継カードを二重に作らない
            again = self.cards.reissue_consumed(
                card.id, op, ledger_path=ledger_path,
                confirmed_by="owner",
                confirmation_reason="未実行を確認", now=NOW)
            self.assertEqual(again.id, new.id)

            # intentのみ (作用したか不明) は再発行できない
            op2 = send_op(target="user-2", payload="別件")
            card2 = self.request(op2)
            self.cards.approve(card2.id, approver="owner", now=NOW)
            self.cards.consume(card2.id, op2, consumer="gate", now=NOW)
            decision = policy.evaluate("external_send", "light",
                                       recipient_allowlisted=True)
            ledger.append(
                ledger_path, tier="light", source="test", actor="rusuban",
                action=op2.action, decision=decision,
                input_text=op2.payload_text, target=op2.target,
                executor="gate", result="intent", task_id="task-x",
                policy_version=policy.POLICY_VERSION,
                effect_digest=card2.effect_digest, scope=op2.scope,
                detail={"approval_id": card2.id,
                        "approval_digest": card2.effect_digest,
                        "approver": "owner"})
            with self.assertRaises(PermissionError):
                self.cards.reissue_consumed(
                    card2.id, op2, ledger_path=ledger_path,
                    confirmed_by="owner",
                    confirmation_reason="未実行のはず", now=NOW)

    def test_confirm_intent_outcome_then_reissue_only_if_not_executed(self):
        # intentのみは人の外部確認を記録するまで再発行できず、
        # 未実行と記録された場合だけ新規 pending へ再発行できる
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = os.path.join(tmp, "ledger.jsonl")
            decision = policy.evaluate("external_send", "light",
                                       recipient_allowlisted=True)

            def intent_only(target, payload, task_id):
                op = send_op(target=target, payload=payload)
                card = self.request(op)
                self.cards.approve(card.id, approver="owner", now=NOW)
                self.cards.consume(card.id, op, consumer="gate", now=NOW)
                ledger.append(
                    ledger_path, tier="light", source="test",
                    actor="rusuban", action=op.action, decision=decision,
                    input_text=op.payload_text, target=op.target,
                    executor="gate", result="intent", task_id=task_id,
                    policy_version=policy.POLICY_VERSION,
                    effect_digest=card.effect_digest, scope=op.scope,
                    detail={"approval_id": card.id,
                            "approval_digest": card.effect_digest,
                            "approver": "owner"})
                return op, card

            op, card = intent_only("user-1", "案内", "task-a")
            for kw in ({"confirmed_by": "rusuban", "outcome": "not_executed",
                        "confirmation_reason": "宛先に記録なし"},
                       {"confirmed_by": "owner", "outcome": "unknown",
                        "confirmation_reason": "宛先に記録なし"},
                       {"confirmed_by": "owner",
                        "outcome": "not_executed",
                        "confirmation_reason": " "}):
                with self.assertRaises((PermissionError, ValueError)):
                    self.cards.confirm_intent_outcome(
                        card.id, ledger_path=ledger_path, now=NOW, **kw)
            confirmed = self.cards.confirm_intent_outcome(
                card.id, ledger_path=ledger_path, confirmed_by="owner",
                outcome="not_executed",
                confirmation_reason="宛先側の受信記録に無いことを確認",
                now=NOW)
            self.assertEqual(confirmed.status, "consumed")
            self.assertEqual(confirmed.recovery_task_id, "task-a")
            rows = {r["card_id"]: r
                    for r in self.cards.reconcile_consumed(ledger_path)}
            self.assertEqual(rows[card.id]["state"],
                             "recovered_not_executed")
            self.assertFalse(rows[card.id]["needs_attention"])
            self.assertFalse(rows[card.id]["safe_to_retry"])
            # 食い違う結果への書き換えはできない
            with self.assertRaises(PermissionError):
                self.cards.confirm_intent_outcome(
                    card.id, ledger_path=ledger_path, confirmed_by="owner",
                    outcome="executed",
                    confirmation_reason="やはり届いていた", now=NOW)
            new = self.cards.reissue_consumed(
                card.id, op, ledger_path=ledger_path,
                confirmed_by="owner",
                confirmation_reason="外部確認で未実行と記録済み", now=NOW)
            self.assertEqual(new.status, "pending")
            self.assertEqual(self.cards.get(card.id).status, "consumed")

            # 実行済みと記録されたものは再発行できない
            op2, card2 = intent_only("user-2", "別件", "task-b")
            self.cards.confirm_intent_outcome(
                card2.id, ledger_path=ledger_path, confirmed_by="owner",
                outcome="executed",
                confirmation_reason="宛先側に受信記録あり", now=NOW)
            with self.assertRaises(PermissionError):
                self.cards.reissue_consumed(
                    card2.id, op2, ledger_path=ledger_path,
                    confirmed_by="owner",
                    confirmation_reason="未実行のはず", now=NOW)

    def test_reconcile_broken_ledger_never_allows_reissue(self):
        # 厳密な走査を通らない台帳では、確認済みの前半だけ見て
        # blocked / intent無しと分類しない。後ろに実行済みの
        # 行が隠れている可能性を排除できないため再発行も止める
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = os.path.join(tmp, "ledger.jsonl")
            op = send_op()
            card = self.request(op)
            self.cards.approve(card.id, approver="owner", now=NOW)
            self.cards.consume(card.id, op, consumer="gate", now=NOW)
            decision = policy.evaluate("external_send", "light",
                                       recipient_allowlisted=True)
            ledger.append(
                ledger_path, tier="light", source="test", actor="rusuban",
                action=op.action, decision=decision,
                input_text=op.payload_text, target=op.target,
                executor="gate", result="blocked", task_id="task-blocked",
                policy_version=policy.POLICY_VERSION,
                effect_digest=card.effect_digest, scope=op.scope,
                detail={"approval_id": card.id,
                        "approval_digest": card.effect_digest,
                        "approver": "owner"})
            # 空行の挿入 (read_all は飛ばしていた) で台帳を壊す
            with open(ledger_path, "a", encoding="utf-8") as f:
                f.write("\n")
            rows = {r["card_id"]: r
                    for r in self.cards.reconcile_consumed(ledger_path)}
            self.assertEqual(rows[card.id]["state"], "mismatch")
            self.assertTrue(rows[card.id]["needs_attention"])
            self.assertFalse(rows[card.id]["safe_to_retry"])
            with self.assertRaises(PermissionError):
                self.cards.reissue_consumed(
                    card.id, op, ledger_path=ledger_path,
                    confirmed_by="owner",
                    confirmation_reason="未実行を確認", now=NOW)
            # 壊れたリンクも「まだ無い (intent無し)」にしない
            broken = os.path.join(tmp, "broken.jsonl")
            os.symlink(os.path.join(tmp, "missing.jsonl"), broken)
            rows = {r["card_id"]: r
                    for r in self.cards.reconcile_consumed(broken)}
            self.assertEqual(rows[card.id]["state"], "mismatch")
            with self.assertRaises(PermissionError):
                self.cards.reissue_consumed(
                    card.id, op, ledger_path=broken,
                    confirmed_by="owner",
                    confirmation_reason="未実行を確認", now=NOW)
            # まだ無い記録先は従来どおり intent無し
            rows = {r["card_id"]: r for r in self.cards.reconcile_consumed(
                os.path.join(tmp, "absent.jsonl"))}
            self.assertEqual(rows[card.id]["state"], "consumed_no_intent")


class ApprovalSummaryTest(unittest.TestCase):
    def test_summary_counts_pending_and_expired_without_writing(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "cards.json")
            cards = approval_cards.ApprovalCards(path)
            kw = dict(summary="案内文の送信", reason="本人が依頼した連絡",
                      requested_by="rusuban", now=NOW)
            cards.request(send_op("user-1"), ttl_seconds=3600, **kw)
            cards.request(send_op("user-2"), ttl_seconds=60, **kw)
            approved = cards.request(send_op("user-3"),
                                     ttl_seconds=3600, **kw)
            cards.approve(approved.id, approver="owner", now=NOW)
            with open(path, "rb") as f:
                before = f.read()
            payload = approval_cards.ApprovalCards(path).summary(
                now=NOW + timedelta(seconds=120))
            with open(path, "rb") as f:
                self.assertEqual(f.read(), before)  # 見るだけでは書かない
            self.assertEqual(payload["counts"]["pending"], 1)
            self.assertEqual(
                payload["counts"]["expired_unprocessed"], 1)
            self.assertEqual(
                payload["counts"]["approved_unconsumed"], 1)
            self.assertEqual(payload["counts"]["total"], 3)
            self.assertTrue(payload["read_only"])
            self.assertFalse(payload["approval_or_rejection_included"])
            # 期限の近い順 (期限切れが先)、生文・digest は出さない
            self.assertEqual([r["state"] for r in payload["cards"]],
                             ["expired_unprocessed", "pending"])
            self.assertEqual(payload["cards"][0]["seconds_remaining"],
                             -60)
            self.assertNotIn("effect_digest", payload["cards"][0])
            self.assertNotIn("こんにちは", str(payload))

    def test_expired_guidance_splits_unapproved_and_approved(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "cards.json")
            cards = approval_cards.ApprovalCards(path)
            kw = dict(summary="案内文の送信", reason="本人が依頼した連絡",
                      requested_by="rusuban", now=NOW)
            unapproved = cards.request(
                send_op("user-1"), ttl_seconds=60, reversible=True,
                rollback_plan="訂正文を送る", **kw)
            approved = cards.request(send_op("user-2"),
                                     ttl_seconds=60, **kw)
            cards.approve(approved.id, approver="owner", now=NOW)
            cards.request(send_op("user-3"), ttl_seconds=3600, **kw)
            # 期限切れが無い間は案内を出さない
            self.assertIsNone(cards.summary(now=NOW)["expired_guidance"])
            with open(path, "rb") as f:
                before = f.read()
            payload = approval_cards.ApprovalCards(path).summary(
                now=NOW + timedelta(seconds=120))
            with open(path, "rb") as f:
                self.assertEqual(f.read(), before)  # 案内も読み取り専用
            guidance = payload["expired_guidance"]
            self.assertEqual(guidance["unapproved_expired"], 1)
            self.assertEqual(guidance["approved_expired"], 1)
            by_id = {c["id"]: c for c in guidance["cards"]}
            self.assertEqual(by_id[unapproved.id]["category"],
                             "unapproved_expired")
            self.assertIn("新規カードを発行",
                          by_id[unapproved.id]["next_step"])
            self.assertEqual(by_id[approved.id]["category"],
                             "approved_expired")
            self.assertIn("消費できない",
                          by_id[approved.id]["next_step"])
            # 再発行判断材料: 作用・宛先・巻き戻し可否・超過秒数が
            # カードごとに1画面へそろう (再発行・承認は含まない)
            u = by_id[unapproved.id]
            self.assertEqual(u["action"], "external_send")
            self.assertEqual(u["destination"], "user-1")
            self.assertTrue(u["reversible"])
            self.assertEqual(u["rollback"], "巻き戻し可能: 訂正文を送る")
            self.assertEqual(u["seconds_overdue"], 60)
            self.assertIn("external_send -> user-1", u["one_screen"])
            self.assertIn("期限超過60秒", u["one_screen"])
            a = by_id[approved.id]
            self.assertEqual(a["destination"], "user-2")
            self.assertFalse(a["reversible"])
            self.assertEqual(a["rollback"], "巻き戻し不可")
            self.assertIn("巻き戻し不可", a["one_screen"])
            # 再発行下書き: 作用・宛先等は引き継ぐが、生文と
            # scope/target の置き方は再指定前提で発行はしない
            draft = u["reissue_draft"]
            self.assertEqual(draft["inherited"]["action"],
                             "external_send")
            self.assertEqual(draft["inherited"]["destination"],
                             "user-1")
            self.assertEqual(draft["inherited"]["summary"],
                             "案内文の送信")
            self.assertEqual(draft["inherited"]["rollback_plan"],
                             "訂正文を送る")
            self.assertIn("action='external_send'",
                          draft["command_template"])
            self.assertIn("'user-1'", draft["command_template"])
            self.assertIn("payload_text=<", draft["command_template"])
            self.assertIn("ttl_seconds=<", draft["command_template"])
            self.assertTrue(draft["draft_only"])
            self.assertFalse(draft["issued"])
            self.assertTrue(
                draft["approval_required_after_issue"])
            self.assertNotIn("こんにちは", str(draft))
            self.assertIn("放置してよい", guidance["leave_as_is"])
            self.assertEqual(len(guidance["do_not"]), 3)
            self.assertTrue(guidance["read_only"])
            self.assertFalse(guidance["reissue_or_approval_included"])
            self.assertNotIn("こんにちは", str(guidance))

    def test_expiring_soon_counts_only_pending_within_one_hour(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "cards.json")
            cards = approval_cards.ApprovalCards(path)
            kw = dict(summary="案内文の送信", reason="本人が依頼した連絡",
                      requested_by="rusuban", now=NOW)
            soon = cards.request(
                send_op("user-1"), ttl_seconds=3600, reversible=True,
                rollback_plan="訂正文を送る", **kw)  # ちょうど1時間は含む
            # 120秒後の時点で残り3601秒となり対象外
            cards.request(send_op("user-2"), ttl_seconds=3721, **kw)
            expired = cards.request(send_op("user-3"), ttl_seconds=60,
                                    **kw)
            approved = cards.request(send_op("user-4"),
                                     ttl_seconds=1800, **kw)
            cards.approve(approved.id, approver="owner", now=NOW)
            # NOW 時点は残り3600秒ちょうどと60秒の2件 (承認済み除く)
            self.assertEqual(
                cards.summary(now=NOW)["expiring_soon"]["count"], 2)
            with open(path, "rb") as f:
                before = f.read()
            # 120秒後: user-3 は期限切れ、承認済みは対象外
            payload = approval_cards.ApprovalCards(path).summary(
                now=NOW + timedelta(seconds=120))
            with open(path, "rb") as f:
                self.assertEqual(f.read(), before)  # 読み取り専用
            soon_payload = payload["expiring_soon"]
            self.assertEqual(soon_payload["within_seconds"], 3600)
            self.assertEqual(soon_payload["count"], 1)
            self.assertEqual([c["id"] for c in soon_payload["cards"]],
                             [soon.id])
            self.assertEqual(
                soon_payload["cards"][0]["seconds_remaining"], 3480)
            # 判断材料: 作用・宛先・巻き戻し可否が1画面にそろう
            soon_card = soon_payload["cards"][0]
            self.assertEqual(soon_card["action"], "external_send")
            self.assertEqual(soon_card["destination"], "user-1")
            self.assertTrue(soon_card["reversible"])
            self.assertEqual(soon_card["rollback"],
                             "巻き戻し可能: 訂正文を送る")
            self.assertIn("external_send -> user-1",
                          soon_card["one_screen"])
            self.assertIn("巻き戻し可能: 訂正文を送る",
                          soon_card["one_screen"])
            self.assertIn("残り3480秒", soon_card["one_screen"])
            self.assertTrue(soon_payload["read_only"])
            self.assertFalse(
                soon_payload["approval_or_rejection_included"])
            self.assertIn("本人が決める",
                          soon_payload["decision_for_human"])
            self.assertNotIn("こんにちは", str(soon_payload))
            # 期限間近と期限切れが同時にあるときは判断順序を添える。
            # 期限内は判断が効くため先、期限切れは放置で実行されず後
            priority = payload["decision_priority"]
            self.assertEqual(
                [(o["rank"], o["kind"], o["count"])
                 for o in priority["order"]],
                [(1, "expiring_soon", 1),
                 (2, "expired_unprocessed", 1)])
            self.assertEqual(priority["order"][0]["card_ids"], [soon.id])
            self.assertEqual(
                priority["order"][0]["nearest_seconds_remaining"], 3480)
            self.assertEqual(priority["order"][1]["card_ids"],
                             [expired.id])
            self.assertIn("1 期限間近1件 (最短残り3480秒)",
                          priority["one_screen"])
            self.assertIn("2 期限切れ未処理1件",
                          priority["one_screen"])
            self.assertTrue(priority["read_only"])
            self.assertFalse(priority["approval_or_rejection_included"])
            self.assertFalse(priority["reissue_included"])
            self.assertNotIn("こんにちは", str(priority))
            # 片方しか無い間は順序付けを出さない
            self.assertIsNone(
                cards.summary(now=NOW)["decision_priority"])


class ApprovalProofTest(unittest.TestCase):
    KEY = "proof-key-for-tests-0123456789"

    def setUp(self):
        self.cards = approval_cards.ApprovalCards()
        self.op = send_op()
        card = self.cards.request(
            self.op, summary="案内文の送信", reason="本人が依頼した連絡のため",
            requested_by="rusuban", now=NOW)
        self.cards.approve(card.id, approver="owner", now=NOW)
        self.card = self.cards.consume(
            card.id, self.op, consumer="gate", now=NOW)

    def test_consumed_proof_verifies_offline_and_binds_operation(self):
        proof = approval_cards.build_proof(self.card, key=self.KEY)
        self.assertEqual(proof["effect_digest"], self.op.effect_digest())
        self.assertEqual(
            approval_cards.verify_proof(proof, key=self.KEY, op=self.op),
            {"valid": True, "reason": "ok"})
        # 宛先・内容が違う操作への流用は引数束縛で止まる
        self.assertEqual(
            approval_cards.verify_proof(
                proof, key=self.KEY, op=send_op(target="user-2")),
            {"valid": False, "reason": "digest_mismatch"})

    def test_tamper_wrong_key_and_extra_fields_fail(self):
        proof = approval_cards.build_proof(self.card, key=self.KEY)
        for changed in (dict(proof, approver="mallory"),
                        dict(proof, status="approved"),
                        dict(proof, extra="x"),
                        {k: v for k, v in proof.items() if k != "mac"}):
            self.assertFalse(approval_cards.verify_proof(
                changed, key=self.KEY)["valid"], changed)
        self.assertEqual(
            approval_cards.verify_proof(
                proof, key="another-key-0123456789abcdef"),
            {"valid": False, "reason": "bad_mac"})

    def test_unconsumed_card_and_short_key_get_no_proof(self):
        card = self.cards.request(
            send_op(target="user-9"), summary="案内文の送信",
            reason="本人が依頼した連絡のため", requested_by="rusuban",
            now=NOW)
        with self.assertRaises(PermissionError):
            approval_cards.build_proof(card, key=self.KEY)
        self.cards.approve(card.id, approver="owner", now=NOW)
        with self.assertRaises(PermissionError):
            approval_cards.build_proof(self.cards.get(card.id), key=self.KEY)
        with self.assertRaises(ValueError):
            approval_cards.build_proof(self.card, key="short")

    def test_proof_file_round_trip_without_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "proof.json")
            approval_cards.write_proof_file(path, self.card, key=self.KEY)
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
            self.assertTrue(approval_cards.verify_proof_file(
                path, key=self.KEY, op=self.op)["valid"])
            with self.assertRaises(FileExistsError):
                approval_cards.write_proof_file(
                    path, self.card, key=self.KEY)
            self.assertEqual(
                approval_cards.verify_proof_file(
                    os.path.join(tmp, "absent.json"), key=self.KEY),
                {"valid": False, "reason": "malformed"})

    def test_proof_file_fsyncs_file_then_parent_dir(self):
        # 本体 fsync だけでは新規証明のディレクトリ登録が
        # クラッシュで消え、承認証明が無かったことになりうる。
        # 親ディレクトリも固定してから返し、固定失敗は成功にしない。
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "proof.json")
            events, real = [], os.fsync

            def recording(fd):
                kind = "dir" if stat.S_ISDIR(os.fstat(fd).st_mode) \
                    else "file"
                events.append(f"fsync:{kind}")
                return real(fd)

            with mock.patch.object(approval_cards.os, "fsync", recording):
                approval_cards.write_proof_file(
                    path, self.card, key=self.KEY)
            self.assertEqual(events, ["fsync:file", "fsync:dir"])
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
            self.assertTrue(approval_cards.verify_proof_file(
                path, key=self.KEY, op=self.op)["valid"])

            path2 = os.path.join(tmp, "proof2.json")

            def failing_dir(fd):
                if stat.S_ISDIR(os.fstat(fd).st_mode):
                    raise OSError("synthetic")
                return real(fd)

            with mock.patch.object(approval_cards.os, "fsync",
                                   failing_dir):
                with self.assertRaises(OSError) as ctx:
                    approval_cards.write_proof_file(
                        path2, self.card, key=self.KEY)
            self.assertNotIn(path2, str(ctx.exception))
            # 書き出し済みファイルは保持され、0600 も維持される
            self.assertTrue(approval_cards.verify_proof_file(
                path2, key=self.KEY, op=self.op)["valid"])
            self.assertEqual(os.stat(path2).st_mode & 0o777, 0o600)


class ApprovalGateRevalidationTest(unittest.TestCase):
    """agent-approval-gate 型: 実行直前の再検証と effect_uncertain 保持。"""

    def setUp(self):
        self.cards = approval_cards.ApprovalCards()

    def approved(self, op=None):
        card = self.cards.request(
            op or send_op(), summary="案内文の送信",
            reason="本人が依頼した連絡のため",
            requested_by="rusuban", now=NOW)
        self.cards.approve(card.id, approver="owner", now=NOW)
        return card

    def test_broken_ledger_does_not_burn_approval(self):
        # 台帳が壊れている間はカードを消費せず止める。handler 未実行
        # なのに承認だけ焼けると、台帳復旧後に再開できない。
        # 復旧後は同じカードで1回だけ実行できる
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = os.path.join(tmp, "ledger.jsonl")
            with open(ledger_path, "w", encoding="utf-8") as f:
                f.write('{"tampered": true}\n')
            card = self.approved()
            calls = []
            effect = gate.EffectExecutor(
                name="synthetic", action="external_send",
                handler=lambda op: calls.append(op))
            with self.assertRaises(gate.GateBlocked):
                gate.execute_with_approved(
                    send_op(), effect, approval_cards=self.cards,
                    card_id=card.id, consumer="gate", source="synthetic",
                    actor="orina", ledger_path=ledger_path, now=NOW)
            self.assertEqual(calls, [])
            self.assertEqual(self.cards.get(card.id).status, "approved")
            os.remove(ledger_path)
            gate.execute_with_approved(
                send_op(), effect, approval_cards=self.cards,
                card_id=card.id, consumer="gate", source="synthetic",
                actor="orina", ledger_path=ledger_path, now=NOW)
            self.assertEqual(len(calls), 1)
            self.assertEqual(self.cards.get(card.id).status, "consumed")

    def test_consume_revalidates_current_policy_before_consuming(self):
        card = self.approved()
        # 承認後に deny 化 / allow 化 / 引用ルール変更があれば
        # 承認を消費せず止める (古い承認を流用しない)
        for decision in (
                policy.Decision(policy.DENY, "R-EXTERNAL", "禁止", "変更"),
                policy.Decision(policy.ALLOW, "R-EXTERNAL", "許可", "変更"),
                policy.Decision(policy.BOUNDARY, "R-OTHER", "別ルール",
                                "変更")):
            with mock.patch.object(gate, "evaluate_operation",
                                   return_value=decision):
                with self.assertRaises(PermissionError):
                    self.cards.consume(card.id, send_op(),
                                       consumer="gate", now=NOW,
                                       tier="light")
            self.assertEqual(self.cards.get(card.id).status, "approved")
        # 現行判定が承認時と同じ boundary・同じルールなら消費できる
        consumed = self.cards.consume(card.id, send_op(),
                                      consumer="gate", now=NOW,
                                      tier="light")
        self.assertEqual(consumed.status, "consumed")

    def test_effect_uncertain_hold_blocks_reissue_until_resolved(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = os.path.join(tmp, "ledger.jsonl")
            card = self.approved()
            self.cards.consume(card.id, send_op(), consumer="gate",
                               now=NOW, tier="light")
            held = self.cards.mark_effect_uncertain(
                card.id, reason_class="timeout", now=NOW)
            self.assertEqual(held.effect_state, "effect_uncertain")
            # 冪等: 最初の分類を保つ
            again = self.cards.mark_effect_uncertain(
                card.id, reason_class="intent_only", now=NOW)
            self.assertEqual(again.effect_uncertain_reason, "timeout")
            self.assertEqual(
                [c.id for c in self.cards.effect_uncertain_cards()],
                [card.id])
            rows = {r["card_id"]: r
                    for r in self.cards.reconcile_consumed(ledger_path)}
            self.assertEqual(rows[card.id]["effect_state"],
                             "effect_uncertain")
            self.assertTrue(rows[card.id]["needs_attention"])
            self.assertFalse(rows[card.id]["safe_to_retry"])
            # intent 無しでも保持中は再発行できない
            with self.assertRaises(PermissionError):
                self.cards.reissue_consumed(
                    card.id, send_op(), ledger_path=ledger_path,
                    confirmed_by="owner",
                    confirmation_reason="未実行を確認", now=NOW)
            # 依頼者・自己名義では解けない
            for name in ("rusuban", "agent", ""):
                with self.assertRaises(PermissionError):
                    self.cards.resolve_effect_uncertain(
                        card.id, confirmed_by=name,
                        outcome="not_executed",
                        confirmation_reason="宛先側に記録なし", now=NOW)
            resolved = self.cards.resolve_effect_uncertain(
                card.id, confirmed_by="owner", outcome="not_executed",
                confirmation_reason="宛先側に記録なし", now=NOW)
            self.assertEqual(resolved.effect_state, "")
            self.assertEqual(self.cards.effect_uncertain_cards(), [])
            new = self.cards.reissue_consumed(
                card.id, send_op(), ledger_path=ledger_path,
                confirmed_by="owner",
                confirmation_reason="未実行を確認", now=NOW)
            self.assertEqual(new.status, "pending")

    def test_executed_resolution_and_invalid_marks_do_not_reissue(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = os.path.join(tmp, "ledger.jsonl")
            path = os.path.join(tmp, "cards.json")
            cards = approval_cards.ApprovalCards(path)
            op = send_op(target="user-2")
            card = cards.request(
                op, summary="案内", reason="依頼のため",
                requested_by="rusuban", now=NOW)
            # 未消費・分類でない理由には保持を立てられない
            with self.assertRaises(ValueError):
                cards.mark_effect_uncertain(
                    card.id, reason_class="timeout", now=NOW)
            cards.approve(card.id, approver="owner", now=NOW)
            cards.consume(card.id, op, consumer="gate", now=NOW,
                          tier="light")
            with self.assertRaises(ValueError):
                cards.mark_effect_uncertain(
                    card.id, reason_class="例外文そのもの", now=NOW)
            cards.mark_effect_uncertain(
                card.id, reason_class="done_record_failed", now=NOW)
            # 保持は永続化され、開き直しても残る
            reopened = approval_cards.ApprovalCards(path)
            self.assertEqual(reopened.get(card.id).effect_state,
                             "effect_uncertain")
            reopened.resolve_effect_uncertain(
                card.id, confirmed_by="owner", outcome="executed",
                confirmation_reason="宛先側で受信を確認", now=NOW)
            # 実行済みと確認されたら保持が解けても再発行できない
            with self.assertRaises(PermissionError):
                reopened.reissue_consumed(
                    card.id, op, ledger_path=ledger_path,
                    confirmed_by="owner",
                    confirmation_reason="未実行を確認", now=NOW)
            # 確認済みへ後から保持は立て直せない
            with self.assertRaises(PermissionError):
                reopened.mark_effect_uncertain(
                    card.id, reason_class="timeout", now=NOW)


if __name__ == "__main__":
    unittest.main()


class WindowsCompatTest(unittest.TestCase):
    def test_ledger_and_cards_work_without_fcntl(self):
        # Windows 単体利用 (quickstart 記載) の入口確認。
        # fcntl・os.pread・os.fchmod が無く msvcrt だけがある
        # 環境を子プロセスで再現し、台帳追記・検証と承認
        # カードの発行→承認→消費が通ることを確かめる。
        # 実 Windows での確認ではない (合成)。
        import subprocess
        import sys
        script = r"""
import os, sys, types
# os.name を切り替える前に標準ライブラリを読み込んでおく
import csv, html, io, json, re, shlex, shutil, statistics, subprocess, tempfile, threading, uuid
sys.modules["fcntl"] = None  # import fcntl を ImportError にする
calls = []
fake = types.ModuleType("msvcrt")
fake.LK_LOCK = 1
fake.LK_UNLCK = 0
fake.locking = lambda fd, mode, n: calls.append((mode, n))
sys.modules["msvcrt"] = fake
os.name = "nt"
for attr in ("pread", "fchmod"):
    if hasattr(os, attr):
        delattr(os, attr)
# パッケージ初期化 (他モジュールの読み込み) を迂回し、
# Orina の核モジュールだけを対象にする
_pkg = types.ModuleType("rusuban")
_pkg.__path__ = [os.path.join(os.getcwd(), "rusuban")]
sys.modules["rusuban"] = _pkg
from rusuban import approval_cards, gate, ledger, policy
base = sys.argv[1]
ledger_path = os.path.join(base, "ledger.jsonl")
ledger.append(ledger_path, tier="light", source="test",
              actor="owner", action="check",
              decision=policy.Decision("allow", "R-READ", "q", "r"))
result = ledger.verify(ledger_path)
assert result["ok"] and result["rows"] == 1, result
cards = approval_cards.ApprovalCards(os.path.join(base, "cards.json"))
op = gate.Operation(action="external_send", scope="user-1",
                    target="user-1", payload_text="hello")
card = cards.request(op, summary="s", reason="r",
                     requested_by="test")
cards.approve(card.id, approver="owner")
consumed = cards.consume(card.id, op, consumer="gate")
assert consumed.status == "consumed", consumed
assert (1, 1) in calls and (0, 1) in calls, calls
print("windows-compat-ok", len(calls))
"""
        with tempfile.TemporaryDirectory() as d:
            proc = subprocess.run(
                [sys.executable, "-c", script, d],
                capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("windows-compat-ok", proc.stdout)

    def test_windows_mode_bits_are_not_judged_as_too_open(self):
        # Windows の st_mode は実ACLでなく 0666 程度の合成値。
        # 権限ビットで判定すると設定・秘密ファイル・鍵が常に
        # 「広すぎる」になり、doctor の次の一手が chmod 提示で
        # 止まり続ける。合成の Windows 判定では不明として扱い、
        # 通常判定では従来どおり広すぎると出ることを確かめる。
        import argparse
        import json as _json
        from rusuban import orina_cli, orina_patrol
        with tempfile.TemporaryDirectory() as d:
            config = os.path.join(d, "config.json")
            with open(config, "w", encoding="utf-8") as f:
                _json.dump({}, f)
            os.chmod(config, 0o666)
            secret = os.path.join(d, "id_rsa")
            with open(secret, "w", encoding="utf-8") as f:
                f.write("synthetic")
            os.chmod(secret, 0o666)
            args = argparse.Namespace(config=config)
            with mock.patch.object(ledger, "_WINDOWS", True):
                diag = orina_cli._delivery_diagnosis(args)
                findings = orina_patrol.check_secret_permissions(
                    home=None, extra_paths=[secret])
                material = ledger._key_permission_material(
                    {"key_present": True, "key_mode_octal": None,
                     "checkpoint_status": "ok", "due": True})
            self.assertFalse(diag["config"]["too_open"])
            self.assertIsNone(diag["config"]["permissions"])
            self.assertEqual(findings, [])
            self.assertFalse(material["tightening_needed"])
            self.assertIsNone(material["fix_held_reason"])
            # 通常 (POSIX) 判定では従来どおり広すぎると出る
            diag = orina_cli._delivery_diagnosis(args)
            self.assertTrue(diag["config"]["too_open"])
            findings = orina_patrol.check_secret_permissions(
                home=None, extra_paths=[secret])
            self.assertEqual([f.rule_id for f in findings],
                             ["R-ORINA-SECRET-PERMS"])

    def test_modules_import_without_getloadavg(self):
        # Windows には os.getloadavg が無い。既定引数に直接書くと
        # 関数定義時点で AttributeError になり、guardian と
        # orina_patrol 自体が読み込めず CLI が起動できない。
        # 合成環境で属性を消してから読み込み、負荷は呼び出し時に
        # 例外 (不明) になること、0 扱いにならないことを確かめる。
        # 実 Windows での確認ではない (合成)。
        import subprocess
        import sys
        script = r"""
import os, sys, types
import csv, html, io, json, re, shlex, shutil, statistics, subprocess, tempfile, threading, uuid
if hasattr(os, "getloadavg"):
    delattr(os, "getloadavg")
_pkg = types.ModuleType("rusuban")
_pkg.__path__ = [os.path.join(os.getcwd(), "rusuban")]
sys.modules["rusuban"] = _pkg
from rusuban import guardian, ledger, orina_patrol
try:
    ledger.system_load_average()
except AttributeError:
    pass
else:
    raise AssertionError("負荷不明は例外でなければならない")
print("no-getloadavg-import-ok")
"""
        proc = subprocess.run(
            [sys.executable, "-c", script],
            capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("no-getloadavg-import-ok", proc.stdout)
