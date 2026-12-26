// The sending host in the bridge (design II.4.4, II.6; host-work-v1
// §11.5): the rig's host (`host`) as a
// host-sender host whose list gives host B (`host-b`) an encryption key,
// and project `build` lists both with messaging on. A send to B is planned,
// its envelope sealed to B's key and committed with the item before any
// put, and the item's status here moves with the puts. Shares the mailbox
// tests' rig (`mb_host`); every name here starts with `sp_`.

/// The rig as a sending host: `mb_host`, and B's encryption key in the
/// list (its `enc_sig` by B's host key).
fn sp_host(rig: &mut LocalRig, root: &Path, os: &ManualOs) -> MbHost {
    let mut host = mb_host(rig, root, os);
    sp_b_key(rig, &mut host, 1);
    mb_tick(rig, &mut host, 0);
    // The Station associated the link: its `heads` with this host's mailbox.
    mb_heads(rig, MB_MAILBOX, 0);
    host
}

/// B's encryption key for its trust generation `generation` (vouched for
/// by B's host key), signed into the list and carried to the host.
fn sp_b_key(rig: &mut LocalRig, host: &mut MbHost, generation: u64) {
    use crate::session_protocol::membership::r9log::secret;
    use atem_client::KeyProvider;
    let mut keys = atem_client::SoftwareKeys::new();
    let (host_key, enc) = (
        atem_client::KeyId::new("b"),
        atem_client::KeyId::new("b enc"),
    );
    keys.insert_ed25519(host_key.clone(), &secret("host b"));
    keys.insert_x25519(enc.clone(), &secret("host b enc"));
    let enc_key = keys.public_key(&enc).unwrap();
    let sig = atem_client::membership::sign_host_enc_key(
        &keys,
        &host_key,
        "acct",
        &host.s.log.genesis_hash(),
        "host-b",
        generation,
        enc_key.as_32().unwrap(),
    )
    .unwrap();
    let action =
        atem_client::membership::host_enc_key("host-b", generation, &enc_key, &sig, false, 0)
            .unwrap();
    sign_and_carry(rig, &mut host.s, action);
}

/// B's view of an envelope: its plaintext, opened with B's key after its
/// signature verified with this host's key.
fn sp_open(rig: &LocalRig, bytes: &[u8]) -> atem_client::host_mail::EnvelopePlain {
    use crate::session_protocol::membership::r9log::secret;
    let object = atem_client::host_mail::parse_object(bytes).unwrap();
    let sender = rig.bridge.host_key.as_ref().unwrap().public_key().unwrap();
    let verified = atem_client::host_mail::VerifiedMail::verify(&object, &sender).unwrap();
    let mut keys = atem_client::SoftwareKeys::new();
    keys.insert_x25519(atem_client::KeyId::new("enc"), &secret("host b enc"));
    atem_client::host_mail::unseal_envelope(&keys, &atem_client::KeyId::new("enc"), &verified)
        .unwrap()
}

/// The engine's row of the task `id` to B: its number, state and bytes.
fn sp_engine(rig: &LocalRig, id: &str) -> (i64, String, Vec<u8>) {
    rig.bridge
        .work
        .store
        .as_ref()
        .unwrap()
        .db
        .query_row(
            "SELECT n, state, bytes FROM mail_outbox WHERE target_host='host-b' AND object_id=?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap()
}

/// The last refusal's code of the engine's row of the task `id`.
fn sp_code(rig: &LocalRig, id: &str) -> Option<String> {
    let db = &rig.bridge.work.store.as_ref().unwrap().db;
    let n = sp_engine(rig, id).0;
    crate::runtime::delegated::outbox::row_state(db, n)
        .unwrap()
        .unwrap()
        .code
}

/// A send to the address `to` that lives an hour.
fn sp_send(rig: &mut LocalRig, to: &str) -> Result<String, String> {
    let mut request = send_request(to);
    request.expires_ms = HOUR;
    send(rig, request)
}

/// The request B reads in the envelope of the task `id`.
fn sp_request(rig: &LocalRig, id: &str) -> atem_client::host_mail::ItemRequest {
    let atem_client::host_mail::EnvelopePlain::Request(request) =
        sp_open(rig, &sp_engine(rig, id).2)
    else {
        panic!("not a request");
    };
    request
}

/// A send to B: planned from the committed list, its envelope (the item's
/// kind and project in its body, its text and target sealed to B's key)
/// committed with the item, Sent, before any put. Nothing runs here.
#[test]
fn a_send_to_another_host_commits_its_sealed_envelope_before_any_put() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let _host = sp_host(&mut rig, root, &os);
        let id = sp_send(&mut rig, "build/host-b").unwrap();
        // Committed (another connection reads it) before any put.
        let other = Store::open(&root.join("runtime")).unwrap();
        let committed: (String, Vec<u8>) = other
            .db
            .query_row(
                "SELECT i.status, o.bytes FROM outbox_hosts i JOIN item_envelopes e ON e.task_id=i.id
                JOIN mail_outbox o ON o.n=e.outbox_n WHERE i.id=?1 AND e.decision IS NULL",
                [&id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(committed.0, "sent");
        assert_eq!(sent_state(&rig, &id), "sent");
        let (_, state, bytes) = sp_engine(&rig, &id);
        assert_eq!(state, "queued");
        assert_eq!(bytes, committed.1);
        let put = sp_out(&mut rig).remove(0);
        assert_eq!(put.object().to_json().to_string().into_bytes(), committed.1);
        let (_, body) = put.mail().unwrap();
        assert_eq!(
            (body.id.as_str(), body.item),
            (id.as_str(), Some(mb_item()))
        );
        let request = sp_request(&rig, &id);
        assert_eq!(request.text, "check");
        assert_eq!(request.from_session.as_deref(), Some(rig.sid.as_str()));
        assert_eq!((request.target.repo, request.target.session), (None, None));
        assert_eq!(rows(&rig, "work"), 0, "nothing runs here");
        let workflow = request.workflow_id;
        assert_eq!(counted(&rig, &format!("send:{workflow}")), 1);
        assert_eq!(counted(&rig, &format!("receive:{workflow}")), 0);
    });
}

/// The address's repo and session parts go to B as they were written, and an
/// address with no host part is the project's one other host.
#[test]
fn an_addresss_repo_and_session_go_to_its_host() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let _host = sp_host(&mut rig, root, &os);
        let id = sp_send(&mut rig, "BUILD/host-b/ses-ab23cd45ef67").unwrap();
        let target = sp_request(&rig, &id).target;
        assert_eq!(
            (target.repo, target.session),
            (None, Some("ses-ab23cd45ef67".into()))
        );
        let id = sp_send(&mut rig, "build").unwrap();
        let item = rig.bridge.collab_status(None, &id).unwrap();
        assert_eq!(item.hosts[0].host_id.as_deref(), Some("host-b"));
        // What names no host or repo makes no item, with the choices (the
        // repos once the host read the project's document).
        rig.until(|r| **r.bridge.documents.held() != Default::default())
            .await;
        for (to, why) in [
            (
                "build/x",
                "no host x in project build; its hosts: host, host-b",
            ),
            (
                "build/host-b/api",
                "no repo api in project build; its repos: github.com/agora-build/build",
            ),
            (
                "other/host-b",
                "no project other of this host; its projects: build",
            ),
        ] {
            let before = rows(&rig, "outbox");
            assert_eq!(sp_send(&mut rig, to).unwrap_err(), why);
            assert_eq!(rows(&rig, "outbox"), before);
        }
    });
}

/// A send with context waits for its publication, then its envelope is sealed
/// with the frozen snapshot, once.
#[test]
fn a_context_send_seals_its_frozen_context() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let _host = sp_host(&mut rig, root, &os);
        let memories = crate::memory::store::Store::open(&root.join("knowledge.db")).unwrap();
        memories
            .upsert_memory(&crate::memory::model::Memory {
                id: "mem_c0ffee01".into(),
                content: "the orders contract changed".into(),
                ..Default::default()
            })
            .unwrap();
        let mut request = send_request("build/host-b");
        request.memory = vec!["mem_c0ffee01".into()];
        let id = send(&mut rig, request).unwrap();
        assert!(sp_publishing(&rig, &id));
        assert_eq!(sent_state(&rig, &id), "sent");
        assert_eq!(rows(&rig, "mail_outbox"), 0, "nothing sealed yet");
        rig.until(|r| r.bridge.work.context_jobs.contains_key(&id))
            .await;
        let (tx, rx) = tokio::sync::oneshot::channel();
        let frozen = snapshot("the orders contract changed");
        tx.send(Ok(vec![frozen.clone()])).unwrap();
        rig.bridge.work.context_jobs.insert(id.clone(), rx);
        rig.until(|r| !sp_publishing(r, &id)).await;
        assert_eq!(sent_state(&rig, &id), "sent");
        assert_eq!(sp_request(&rig, &id).context, [frozen]);
    });
}

/// The puts the bridge hands the link now.
fn sp_out(rig: &mut LocalRig) -> Vec<atem_client::host_mail::mailbox::MailboxPut> {
    use crate::runtime::delegated::station::Call;
    rig.bridge
        .mail_outgoing()
        .into_iter()
        .filter_map(|call| match call {
            Call::MailboxPut(put) => Some(put),
            _ => None,
        })
        .collect()
}

/// The Station's `mailbox_stored` for `put`, its host online, read by the
/// link.
fn sp_stored(rig: &mut LocalRig, put: &atem_client::host_mail::mailbox::MailboxPut) {
    sp_stored_for(rig, put, true);
}

/// [`sp_stored`], its host `online` or not.
fn sp_stored_for(
    rig: &mut LocalRig,
    put: &atem_client::host_mail::mailbox::MailboxPut,
    online: bool,
) {
    let stored = atem_client::host_mail::mailbox::MailboxStored {
        request_id: put.request_id.clone(),
        id: put.mail().unwrap().1.id,
        online,
    };
    mb_receive(rig, &stored.to_json().unwrap().to_string());
}

/// The Station's `mailbox_put_refused` of `put` with `code`.
fn sp_refused(
    rig: &mut LocalRig,
    put: &atem_client::host_mail::mailbox::MailboxPut,
    code: atem_client::host_mail::mailbox::PutRefusal,
) {
    let refused = atem_client::host_mail::mailbox::MailboxPutRefused {
        request_id: put.request_id.clone(),
        id: put.mail().unwrap().1.id,
        code,
    };
    mb_receive(rig, &refused.to_json().unwrap().to_string());
}

/// `D`, moved by the tests.
fn sp_d(rig: &LocalRig, at: u64) {
    rig.bridge.start_view().now_d_ms = Some(at);
}

/// A put carries exactly the sealed bytes; stored, the item is Relayed (`<host>
/// is offline` while its host isn't there, by the last answer), and the same
/// bytes go again every 10 minutes (fresh ids), never sooner.
#[test]
fn a_put_carries_the_sealed_bytes_and_repeats_every_ten_minutes() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let _host = sp_host(&mut rig, root, &os);
        let t = host_now().wall_ms;
        sp_d(&rig, t);
        let id = sp_send(&mut rig, "build/host-b").unwrap();
        let puts = sp_out(&mut rig);
        assert_eq!(puts.len(), 1);
        let (_, _, bytes) = sp_engine(&rig, &id);
        assert_eq!(puts[0].object().to_json().to_string().into_bytes(), bytes);
        assert!(sp_out(&mut rig).is_empty(), "live");
        sp_stored_for(&mut rig, &puts[0], false);
        assert_eq!(sent_state(&rig, &id), "relayed (host-b is offline)");
        assert_eq!(sp_engine(&rig, &id).1, "stored");
        sp_d(&rig, t + 10 * 60_000 - 1);
        assert!(sp_out(&mut rig).is_empty());
        sp_d(&rig, t + 10 * 60_000);
        let again = sp_out(&mut rig);
        assert_eq!(again.len(), 1);
        assert_ne!(again[0].request_id, puts[0].request_id);
        assert_eq!(again[0].object().to_json().to_string().into_bytes(), bytes);
        sp_stored(&mut rig, &again[0]);
        assert_eq!(sent_state(&rig, &id), "relayed");
        assert_eq!(sp_engine(&rig, &id).2, bytes, "never sealed again");
    });
}

/// A put whose `mailbox_stored` is lost goes again after 35 s with a fresh
/// id and the same bytes; the first's late answer is drained.
#[test]
fn a_lost_stored_is_put_again_with_the_same_bytes() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let mut host = sp_host(&mut rig, root, &os);
        sp_d(&rig, host_now().wall_ms);
        let id = sp_send(&mut rig, "build/host-b").unwrap();
        let first = sp_out(&mut rig).remove(0);
        mb_tick(&mut rig, &mut host, 34_999);
        assert!(sp_out(&mut rig).is_empty());
        mb_tick(&mut rig, &mut host, 1);
        let second = sp_out(&mut rig).remove(0);
        assert_ne!(second.request_id, first.request_id);
        assert_eq!(second.object(), first.object());
        sp_stored(&mut rig, &first);
        assert_eq!(sent_state(&rig, &id), "sent", "drained");
        sp_stored(&mut rig, &second);
        assert_eq!(sent_state(&rig, &id), "relayed");
    });
}

/// `quota`: put again after the backoff; `forbidden`: not again on that
/// link generation, again on the next, the item Sent all along;
/// `id_reused`: never taken, the item Cancelled, `not accepted`, put no more
/// (`expired`: Cancelled, `expired`).
#[test]
fn quota_is_retried_and_other_refusals_are_final() {
    local_test(async |root| {
        use atem_client::host_mail::mailbox::PutRefusal;
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let _host = sp_host(&mut rig, root, &os);
        let t = host_now().wall_ms;
        sp_d(&rig, t);
        let id = sp_send(&mut rig, "build/host-b").unwrap();
        let put = sp_out(&mut rig).remove(0);
        sp_refused(&mut rig, &put, PutRefusal::Quota);
        assert_eq!(sent_state(&rig, &id), "sent");
        sp_d(&rig, t + 29_999);
        assert!(sp_out(&mut rig).is_empty());
        sp_d(&rig, t + 30_000);
        let put = sp_out(&mut rig).remove(0);
        // `forbidden`: final on this link generation (ruling R41).
        sp_refused(&mut rig, &put, PutRefusal::Forbidden);
        assert_eq!(sp_code(&rig, &id).as_deref(), Some("forbidden"));
        assert_eq!(sent_state(&rig, &id), "sent");
        sp_d(&rig, t + 60_000);
        assert!(sp_out(&mut rig).is_empty(), "not again on this generation");
        rig.bridge.station.as_mut().unwrap().sync_link(
            Some(2),
            1,
            || crate::runtime::delegated::station::LinkKind::Routed,
            || Some(ORIGIN.into()),
        );
        mb_heads(&mut rig, MB_MAILBOX, 0);
        let put = sp_out(&mut rig).remove(0);
        sp_refused(&mut rig, &put, PutRefusal::IdReused);
        assert_eq!(sent_state(&rig, &id), "cancelled (not accepted)");
        sp_d(&rig, t + 3_000_000);
        assert!(sp_out(&mut rig).is_empty());
        let late = sp_send(&mut rig, "build/host-b").unwrap();
        let put = sp_out(&mut rig).remove(0);
        sp_refused(&mut rig, &put, PutRefusal::Expired);
        assert_eq!(sent_state(&rig, &late), "cancelled (expired)");
    });
}

/// designs/messages-and-tasks.md §10: an item with no receipt by its expiry
/// is Cancelled here, `expired`, and put no more.
#[test]
fn an_object_past_its_expiry_is_never_put_again() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let mut host = sp_host(&mut rig, root, &os);
        sp_d(&rig, host_now().wall_ms);
        let id = sp_send(&mut rig, "build/host-b").unwrap();
        let put = sp_out(&mut rig).remove(0);
        sp_stored(&mut rig, &put);
        let expires_at = put.mail().unwrap().1.expires_at;
        sp_d(&rig, expires_at);
        mb_tick(&mut rig, &mut host, 0);
        assert_eq!(sent_state(&rig, &id), "cancelled (expired)");
        assert_eq!(sp_engine(&rig, &id).1, "expired");
        assert!(sp_out(&mut rig).is_empty());
    });
}

/// An identity change on the live link retires the live puts: their late
/// answers are drained and nothing more is put on that socket; a new
/// socket puts the same bytes again.
#[test]
fn an_identity_change_retires_the_puts() {
    local_test(async |root| {
        use crate::runtime::delegated::station::LinkKind;
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let _host = sp_host(&mut rig, root, &os);
        sp_d(&rig, host_now().wall_ms);
        let id = sp_send(&mut rig, "build/host-b").unwrap();
        let first = sp_out(&mut rig).remove(0);
        let mut moved = rig.bridge.work_host();
        moved.host_trust_gen = 2;
        let station = rig.bridge.station.as_mut().unwrap();
        station.on_identity(crate::runtime::delegated::sync::HostIdentity {
            host: moved,
            genesis: None,
            host_key: None,
        });
        assert!(sp_out(&mut rig).is_empty(), "nothing on that socket");
        sp_stored(&mut rig, &first);
        assert_eq!(sent_state(&rig, &id), "sent", "drained");
        rig.bridge.station.as_mut().unwrap().sync_link(
            Some(2),
            2,
            || LinkKind::Routed,
            || Some(ORIGIN.into()),
        );
        mb_heads(&mut rig, MB_MAILBOX, 0);
        let again = sp_out(&mut rig).remove(0);
        assert_eq!(again.object(), first.object());
    });
}

/// The engine's other policy (ruling R37): a receipt, already sealed
/// and enqueued in its caller's transaction, is put until the Station
/// stores it (again on a new link generation while unanswered), never
/// after.
#[test]
fn a_receipt_is_put_until_stored_never_after() {
    local_test(async |root| {
        use crate::runtime::delegated::outbox::{self, Policy};
        use crate::runtime::delegated::station::LinkKind;
        use crate::session_protocol::membership::r9log::secret;
        use atem_client::KeyProvider;
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let host = sp_host(&mut rig, root, &os);
        let t = host_now().wall_ms;
        sp_d(&rig, t);
        // This host's receipt of an item of B's, sealed to B's key.
        let mut keys = atem_client::SoftwareKeys::new();
        keys.insert_ed25519(atem_client::KeyId::new("host"), &secret("delegated host"));
        keys.insert_x25519(atem_client::KeyId::new("b"), &secret("host b enc"));
        let b_enc = keys.public_key(&atem_client::KeyId::new("b")).unwrap();
        let list = rig.bridge.membership.as_ref().unwrap().membership();
        let fields = atem_client::host_mail::MailFields {
            account_id: "acct".into(),
            genesis_hash: host.s.log.genesis_hash(),
            sender: atem_client::host_mail::HostRef {
                host_id: "host".into(),
                host_trust_gen: 1,
            },
            recipient: atem_client::host_mail::HostRef {
                host_id: "host-b".into(),
                host_trust_gen: 1,
            },
            item: None,
            enc_kid: atem_client::keys::enc_kid(&b_enc).unwrap(),
            id: uuid::Uuid::new_v4().to_string(),
            created_at: t,
            expires_at: t + HOUR,
            signed_at_head: list.head(),
        };
        let item = uuid::Uuid::new_v4().to_string();
        let receipt = Receipt::new(&item, Status::Delivered, None, t, 1, None).unwrap();
        let bytes = atem_client::host_mail::seal_result(
            &keys,
            &atem_client::KeyId::new("host"),
            &fields,
            &receipt,
            &b_enc,
        )
        .unwrap()
        .to_json()
        .to_string()
        .into_bytes();
        let store = rig.bridge.work.store.as_ref().unwrap();
        let tx = store.db.unchecked_transaction().unwrap();
        let n = outbox::enqueue(&tx, &bytes, &fields.recipient, Policy::UntilStored).unwrap();
        tx.commit().unwrap();
        let first = sp_out(&mut rig).remove(0);
        assert_eq!(first.object().to_json().to_string().into_bytes(), bytes);
        // Reconnected, unanswered: put again (once the new generation's
        // `heads` came).
        rig.bridge.station.as_mut().unwrap().sync_link(
            Some(2),
            1,
            || LinkKind::Routed,
            || Some(ORIGIN.into()),
        );
        assert!(sp_out(&mut rig).is_empty());
        mb_heads(&mut rig, MB_MAILBOX, 0);
        let second = sp_out(&mut rig).remove(0);
        assert_ne!(second.request_id, first.request_id);
        sp_stored(&mut rig, &second);
        let state = |rig: &LocalRig| {
            outbox::row_state(&rig.bridge.work.store.as_ref().unwrap().db, n)
                .unwrap()
                .unwrap()
                .state
        };
        assert_eq!(state(&rig), "done");
        sp_d(&rig, t + 30 * 60_000);
        assert!(sp_out(&mut rig).is_empty(), "never after it was stored");
    });
}

/// No put goes before the Station associated the link (review M1): the
/// first `heads` of a link generation announcing this host's mailbox; a
/// new generation waits for its own.
#[test]
fn no_put_goes_before_the_links_heads() {
    local_test(async |root| {
        use crate::runtime::delegated::station::LinkKind;
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let _host = sp_host(&mut rig, root, &os);
        sp_d(&rig, host_now().wall_ms);
        rig.bridge.station.as_mut().unwrap().sync_link(
            Some(2),
            2,
            || LinkKind::Routed,
            || Some(ORIGIN.into()),
        );
        let id = sp_send(&mut rig, "build/host-b").unwrap();
        assert_eq!(sp_engine(&rig, &id).1, "queued");
        assert!(sp_out(&mut rig).is_empty(), "no heads on this generation");
        mb_heads(&mut rig, MB_MAILBOX, 0);
        assert_eq!(sp_out(&mut rig).len(), 1);
    });
}

/// The puts' times are all on `D` (review L1): an answer that comes with
/// no reading of `D` writes nothing (no schedule from another clock); the
/// row is due again, put again once `D` reads.
#[test]
fn an_answer_with_no_reading_of_d_writes_nothing() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let _host = sp_host(&mut rig, root, &os);
        let t = host_now().wall_ms;
        sp_d(&rig, t);
        let id = sp_send(&mut rig, "build/host-b").unwrap();
        let put = sp_out(&mut rig).remove(0);
        rig.bridge.start_view().now_d_ms = None;
        sp_stored(&mut rig, &put);
        assert_eq!(sent_state(&rig, &id), "sent");
        assert_eq!(sp_engine(&rig, &id).1, "queued");
        assert!(sp_out(&mut rig).is_empty(), "nothing put without `D`");
        sp_d(&rig, t);
        let again = sp_out(&mut rig).remove(0);
        sp_stored(&mut rig, &again);
        assert_eq!(sent_state(&rig, &id), "relayed");
    });
}

/// A send to B with `memory` as context, publishing: its id.
fn sp_context_send(rig: &mut LocalRig, root: &Path) -> String {
    let memories = crate::memory::store::Store::open(&root.join("knowledge.db")).unwrap();
    memories
        .upsert_memory(&crate::memory::model::Memory {
            id: "mem_c0ffee02".into(),
            content: "the orders contract changed".into(),
            ..Default::default()
        })
        .unwrap();
    let mut request = send_request("build/host-b");
    request.memory = vec!["mem_c0ffee02".into()];
    request.expires_ms = HOUR;
    send(rig, request).unwrap()
}

/// The publication of `id` completes with its frozen snapshot.
async fn sp_publish(rig: &mut LocalRig, id: &str) {
    rig.until(|r| r.bridge.work.context_jobs.contains_key(id))
        .await;
    let (tx, rx) = tokio::sync::oneshot::channel();
    tx.send(Ok(vec![snapshot("the orders contract changed")]))
        .unwrap();
    rig.bridge.work.context_jobs.insert(id.to_string(), rx);
}

/// Whether the item `id`'s context is still being published.
fn sp_publishing(rig: &LocalRig, id: &str) -> bool {
    let store = rig.bridge.work.store.as_ref().unwrap();
    let row = crate::runtime::collab::sent(&store.db, id).unwrap();
    row.unwrap().publishing
}

/// A context send whose envelope can't be sealed when its publication
/// completes (no host key now) stays Sent and is tried again.
#[test]
fn a_context_send_that_cant_be_sealed_now_is_tried_again() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let _host = sp_host(&mut rig, root, &os);
        let id = sp_context_send(&mut rig, root);
        // The host key gone: no envelope can be signed.
        let file = rig
            .bridge
            .pairing
            .as_ref()
            .unwrap()
            .host_channel_key
            .clone();
        let aside = file.with_extension("aside");
        std::fs::rename(&file, &aside).unwrap();
        rig.bridge.host_key = None;
        sp_publish(&mut rig, &id).await;
        rig.until(|r| publication_tries(r, &id) > 0).await;
        assert!(sp_publishing(&rig, &id));
        assert_eq!(sent_state(&rig, &id), "sent");
        assert_eq!(rows(&rig, "mail_outbox"), 0);
        std::fs::rename(&aside, &file).unwrap();
    });
}

/// A row whose bytes no longer read is refused (`malformed`) and leaves
/// the due rows, instead of taking a place every pass (review L4); its item
/// never goes: Cancelled, `not accepted`.
#[test]
fn a_row_whose_bytes_dont_read_is_refused() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let _host = sp_host(&mut rig, root, &os);
        sp_d(&rig, host_now().wall_ms);
        let id = sp_send(&mut rig, "build/host-b").unwrap();
        rig.bridge
            .work
            .store
            .as_ref()
            .unwrap()
            .db
            .execute(
                "UPDATE mail_outbox SET bytes=x'7b7d' WHERE object_id=?1",
                [&id],
            )
            .unwrap();
        assert!(sp_out(&mut rig).is_empty());
        assert_eq!(sp_code(&rig, &id).as_deref(), Some("malformed"));
        assert_eq!(sent_state(&rig, &id), "cancelled (not accepted)");
        let due = crate::runtime::delegated::outbox::due(
            rig.bridge.work.store.as_ref().unwrap(),
            &atem_client::host_mail::HostRef {
                host_id: "host".into(),
                host_trust_gen: 1,
            },
            host_now().wall_ms,
            crate::runtime::delegated::outbox::Place {
                link_gen: 1,
                head_seq: 0,
            },
            &[],
            8,
        )
        .unwrap();
        assert!(due.is_empty());
    });
}

/// A seal that fails inside the accepting transaction leaves nothing of
/// the send (review L6): no item, task, counter, envelope or engine row.
#[test]
fn a_failed_seal_rolls_the_whole_send_back() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let _host = sp_host(&mut rig, root, &os);
        let file = rig
            .bridge
            .pairing
            .as_ref()
            .unwrap()
            .host_channel_key
            .clone();
        std::fs::rename(&file, file.with_extension("aside")).unwrap();
        rig.bridge.host_key = None;
        let before: Vec<i64> = [
            "outbox",
            "work",
            "counters",
            "item_envelopes",
            "mail_outbox",
        ]
        .iter()
        .map(|t| rows(&rig, t))
        .collect();
        assert_eq!(
            sp_send(&mut rig, "build/host-b").unwrap_err(),
            // Refused now, and nothing retries it (review L-N1).
            "host senders' outbox unavailable (no device list or host key); see `atem status`"
        );
        let after: Vec<i64> = [
            "outbox",
            "work",
            "counters",
            "item_envelopes",
            "mail_outbox",
        ]
        .iter()
        .map(|t| rows(&rig, t))
        .collect();
        assert_eq!(after, before);
    });
}

/// The envelope follows the committed list when the item is accepted, not
/// the one that planned it (review L6): B's key rotated while the context
/// published, the envelope is sealed to the new key, signed at the new head.
#[test]
fn a_context_send_seals_to_the_list_at_acceptance() {
    local_test(async |root| {
        use crate::session_protocol::membership::r9log::secret;
        use atem_client::KeyProvider;
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let mut host = sp_host(&mut rig, root, &os);
        let id = sp_context_send(&mut rig, root);
        // B's key rotates.
        let mut keys = atem_client::SoftwareKeys::new();
        let (host_key, enc) = (
            atem_client::KeyId::new("b"),
            atem_client::KeyId::new("b enc 2"),
        );
        keys.insert_ed25519(host_key.clone(), &secret("host b"));
        keys.insert_x25519(enc.clone(), &secret("host b enc 2"));
        let enc_key = keys.public_key(&enc).unwrap();
        let sig = atem_client::membership::sign_host_enc_key(
            &keys,
            &host_key,
            "acct",
            &host.s.log.genesis_hash(),
            "host-b",
            1,
            enc_key.as_32().unwrap(),
        )
        .unwrap();
        let action =
            atem_client::membership::host_enc_key("host-b", 1, &enc_key, &sig, false, 0).unwrap();
        sign_and_carry(&mut rig, &mut host.s, action);
        let head = rig.bridge.membership.as_ref().unwrap().head();
        sp_publish(&mut rig, &id).await;
        rig.until(|r| !sp_publishing(r, &id)).await;
        let bytes = sp_engine(&rig, &id).2;
        let object = atem_client::host_mail::parse_object(&bytes).unwrap();
        let (_, body) = atem_client::host_mail::MailBody::from_object(&object).unwrap();
        assert_eq!(body.signed_at_head, head);
        assert_eq!(body.enc_kid, atem_client::keys::enc_kid(&enc_key).unwrap());
        let sender = rig.bridge.host_key.as_ref().unwrap().public_key().unwrap();
        let verified = atem_client::host_mail::VerifiedMail::verify(&object, &sender).unwrap();
        assert!(atem_client::host_mail::unseal_envelope(&keys, &enc, &verified).is_ok());
    });
}

/// The sender's limits (designs/messages-and-tasks.md §13) refuse a send to
/// another host at send, before anything is sealed for it: a context send
/// while the session's earlier sends, those still publishing included, fill
/// the hour; a send without context once the counted ones do. A refused send
/// leaves no item and no envelope.
#[test]
fn a_remote_send_over_the_senders_limits_is_refused_at_send() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let _host = sp_host(&mut rig, root, &os);
        // The hour's limit less one, each a workflow of its own.
        let per_hour = i64::from(crate::runtime::collab::LIMITS.per_hour);
        assert_eq!(per_hour, 30);
        let limit = "limit: 30 items per hour";
        for _ in 0..per_hour - 1 {
            sp_send(&mut rig, "build/host-b").unwrap();
        }
        let hour = format!("hour:{}", rig.sid);
        assert_eq!(counted(&rig, &hour), per_hour - 1);
        // A context send: publishing, counted at send toward the hour.
        let publishing = sp_context_send(&mut rig, root);
        assert!(sp_publishing(&rig, &publishing));
        let context_send = |rig: &mut LocalRig| {
            let mut request = send_request("build/host-b");
            request.memory = vec!["mem_c0ffee02".into()];
            send(rig, request)
        };
        assert_eq!(context_send(&mut rig).unwrap_err(), limit);
        // A send without context counts what was accepted: one more goes,
        // then none does.
        sp_send(&mut rig, "build/host-b").unwrap();
        assert_eq!(counted(&rig, &hour), per_hour);
        let tables = ["outbox", "item_envelopes", "mail_outbox"];
        let before = tables.map(|t| rows(&rig, t));
        assert_eq!(sp_send(&mut rig, "build/host-b").unwrap_err(), limit);
        assert_eq!(context_send(&mut rig).unwrap_err(), limit);
        assert_eq!(tables.map(|t| rows(&rig, t)), before, "nothing kept");
    });
}

/// `forbidden` is held to where its put went (review L-N2): a device-list
/// move between the put and its answer counts as a move after it, so the
/// object goes again at once, on the same link generation.
#[test]
fn a_list_move_between_a_put_and_its_forbidden_counts() {
    local_test(async |root| {
        use atem_client::host_mail::mailbox::PutRefusal;
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let mut host = sp_host(&mut rig, root, &os);
        sp_d(&rig, host_now().wall_ms);
        let id = sp_send(&mut rig, "build/host-b").unwrap();
        let put = sp_out(&mut rig).remove(0);
        // The list moves while the put is out (B's new `add_host`, say).
        sign_and_carry(
            &mut rig,
            &mut host.s,
            hs_project("more", "more", &["host", "host-b"], true),
        );
        sp_refused(&mut rig, &put, PutRefusal::Forbidden);
        assert_eq!(sp_code(&rig, &id).as_deref(), Some("forbidden"));
        let again = sp_out(&mut rig);
        assert_eq!(again.len(), 1, "the move came after the put");
        assert_eq!(again[0].object(), put.object());
        // Refused again with no move since: held.
        sp_refused(&mut rig, &again[0], PutRefusal::Forbidden);
        assert!(sp_out(&mut rig).is_empty());
    });
}
