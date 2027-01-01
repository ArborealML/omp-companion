use super::*;
use omp_core::restricted_writer::{Refusal, State};
use rusqlite::{Connection, ErrorCode};

fn id() -> Id {
    Id(Uuid::new_v4())
}

fn scope() -> Scope {
    Scope {
        binding: id(), session: id(), branch: id(),
        generation: 1.try_into().unwrap(), policy: 1.try_into().unwrap(),
    }
}

fn next(scope: Scope) -> Scope {
    Scope { generation: (scope.generation.get() + 1).try_into().unwrap(), ..scope }
}

fn target() -> Target {
    Target {
        run: id(), command: id(), claim: id(),
        audience: 1.try_into().unwrap(), grant: 1.try_into().unwrap(), journal: 1.try_into().unwrap(),
    }
}

fn observer(owner: &Owner) -> Connection {
    let db = Connection::open(owner.file()).unwrap();
    db.busy_timeout(Duration::ZERO).unwrap();
    db
}

#[test]
fn does_not_adopt_an_owner_replaced_at_its_original_path() {
    let home = tempfile::tempdir().unwrap();
    let path = home.path().join("binding");
    let scope = scope();
    let owner = Owner::create(&path, scope).unwrap();
    let stored = owner.identity();
    let previous = home.path().join("previous.sqlite");
    fs::rename(owner.file(), &previous).unwrap();
    fs::copy(previous, owner.file()).unwrap();
    assert_eq!(Owner::open(&path, stored).err(), Some(Error::Ownership));
    assert_eq!(owner.advance(scope, next(scope)), Err(Error::Ownership));
}

#[test]
fn an_issued_generation_stays_held_when_reopened_without_a_child() {
    let home = tempfile::tempdir().unwrap();
    let path = home.path().join("binding");
    let current = scope();
    let owner = Owner::create(&path, current).unwrap();
    assert_eq!(owner.issue(next(current)), Err(Error::Scope));
    assert_eq!(owner.issue(current), Ok(()));
    let identity = owner.identity();
    drop(owner);
    let reopened = Owner::open(&path, identity).unwrap();
    assert_eq!(reopened.require_lease(current), Err(Error::LeaseLost));
    assert_eq!(reopened.issue(current), Err(Error::Held));
    assert_eq!(reopened.advance(current, next(current)), Err(Error::Held));
}

#[test]
fn rejects_an_executable_that_does_not_match_the_trusted_manifest() {
    let home = tempfile::tempdir().unwrap();
    let wrong = home.path().join("ordinary-cli");
    fs::write(&wrong, b"synthetic wrong executable").unwrap();
    assert_eq!(Executable::verify(&wrong, &[0; 32]).err(), Some(Error::Executable));
}

#[tokio::test]
async fn refuses_oversize_and_partial_pipe_records() {
    let bytes = vec![b'x'; MAX_BYTES + 1];
    let mut oversized = BufReader::with_capacity(1024, bytes.as_slice());
    assert_eq!(receive(&mut oversized, scope(), None).await.err(), Some(Error::Protocol));
    let scope = scope();
    // An otherwise valid reply is still not a record without the trailing LF.
    let json = format!(
        "{{\"version\":1,\"required\":[\"restricted_text\"],\"scope\":{},\"op\":{{\"type\":\"stopped\"}}}}",
        serde_json::to_string(&scope).unwrap(),
    );
    let mut partial = BufReader::new(json.as_bytes());
    assert_eq!(receive(&mut partial, scope, None).await.err(), Some(Error::Io));
}

// Run these ignored tests with the separately compiled oh-my-pi-daily
// restricted writer, not the regular CLI. Set OMP_TEST_RESTRICTED_WRITER to
// its absolute path and OMP_TEST_RESTRICTED_WRITER_SHA256 to the digest from
// the fixture's build manifest. The host needs the launcher namespace support.
fn executable() -> Executable {
    let path = std::env::var_os("OMP_TEST_RESTRICTED_WRITER").unwrap();
    let hex = std::env::var("OMP_TEST_RESTRICTED_WRITER_SHA256").unwrap();
    assert_eq!(hex.len(), 64);
    let digest = std::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap());
    Executable::verify(Path::new(&path), &digest).unwrap()
}

#[tokio::test]
#[ignore = "requires the separately compiled restricted writer and Linux namespace support"]
async fn competing_launch_cannot_take_the_lease_or_use_a_wrong_generation() {
    let binary = executable();
    let fresh = tempfile::tempdir().unwrap();
    let current = scope();
    let owner = Owner::create(&fresh.path().join("first"), current).unwrap();
    assert_eq!(Writer::launch(&owner, &binary, next(current), || Some(())).await.err(), Some(Error::Scope));
    let mut writer = Writer::launch(&owner, &binary, current, || Some(())).await.unwrap();
    assert_eq!(Writer::launch(&owner, &binary, current, || Some(())).await.err(), Some(Error::Held));
    let witness = observer(&owner);
    assert_eq!(
        witness.execute_batch("BEGIN IMMEDIATE").unwrap_err().sqlite_error_code(),
        Some(ErrorCode::DatabaseBusy),
    );
    let other_scope = scope();
    let other_owner = Owner::create(&fresh.path().join("second"), other_scope).unwrap();
    let mut parallel = Writer::launch(&other_owner, &binary, other_scope, || Some(())).await.unwrap();
    parallel.stop().await.unwrap();

    let target = target();
    assert_eq!(writer.exchange(next(current), Command::Status { target }, || Some(())).await.err(), Some(Error::Scope));
    assert!(matches!(
        writer.exchange(current, Command::Deliver {
            target, author: id(), input: Input::Prompt { text: "synthetic café".into() },
        }, || Some(())).await,
        Ok(Some(Reply::Admit { .. }))
    ));
    let Some(Reply::Request { call, .. }) = writer.exchange(current, Command::Admitted { target }, || Some(())).await.unwrap() else {
        panic!("missing model proposal");
    };
    writer.suspend(current).await.unwrap();
    assert_eq!(writer.exchange(current, Command::Status { target }, || Some(())).await.err(), Some(Error::State));
    assert_eq!(writer.resume(next(current), || Some(())).await, Err(Error::Scope));
    assert_eq!(writer.resume(current, || None::<()>).await, Err(Error::Authority));
    writer.resume(current, || Some(())).await.unwrap();
    let text = "\0".repeat(8192);
    let Some(Reply::Publish { event, text: returned, .. }) = writer.exchange(current, Command::Complete {
        target, call, text: text.clone(),
    }, || Some(())).await.unwrap() else {
        panic!("missing publication proposal");
    };
    assert_eq!(returned, text);
    assert!(writer.exchange(current, Command::Committed { target, event }, || Some(())).await.unwrap().is_none());
    assert!(matches!(writer.exchange(current, Command::Status { target }, || Some(())).await,
        Ok(Some(Reply::Disposition { state: State::Settled, .. }))));
    writer.stop().await.unwrap();
    witness.execute_batch("BEGIN IMMEDIATE; ROLLBACK").unwrap();
    assert_eq!(Writer::launch(&owner, &binary, current, || Some(())).await.err(), Some(Error::Held));
    owner.advance(current, next(current)).unwrap();
    let mut replacement = Writer::launch(&owner, &binary, next(current), || Some(())).await.unwrap();
    replacement.stop().await.unwrap();
}

#[tokio::test]
#[ignore = "requires the separately compiled restricted writer and Linux namespace support"]
async fn pipe_loss_with_unconfirmed_exit_does_not_allow_replacement_after_restart() {
    let binary = executable();
    let fresh = tempfile::tempdir().unwrap();
    let current = scope();
    let path = fresh.path().join("owner");
    let owner = Owner::create(&path, current).unwrap();
    let mut writer = Writer::launch(&owner, &binary, current, || Some(())).await.unwrap();
    let target = target();
    let mut permitted = true;
    assert_eq!(writer.exchange(current, Command::Status { target }, || {
        std::mem::take(&mut permitted).then_some(())
    }).await.err(), Some(Error::Authority));
    // That command might already have reached the writer. No following command
    // can use the pipe after the authority was lost during the exchange.
    assert_eq!(writer.exchange(current, Command::Status { target }, || Some(())).await.err(), Some(Error::State));
    // Witness exit without recording it through the owner state machine, as
    // when a hub dies after the channel goes away. An unlocked file alone is
    // not proof a restarted hub can reuse the generation or advance it.
    assert!(time_limit_exit(&mut writer.child).await);
    drop(writer);
    let reopened = Owner::open(&path, owner.identity()).unwrap();
    observer(&reopened).execute_batch("BEGIN IMMEDIATE; ROLLBACK").unwrap();
    assert_eq!(reopened.advance(current, next(current)), Err(Error::Held));
    assert_eq!(Writer::launch(&reopened, &binary, current, || Some(())).await.err(), Some(Error::Held));
}

async fn time_limit_exit(child: &mut Child) -> bool {
    matches!(timeout_at(Instant::now() + DEADLINE, child.wait()).await, Ok(Ok(_)))
}

#[tokio::test]
#[ignore = "requires the separately compiled restricted writer and Linux namespace support"]
async fn consumes_one_steer_and_one_answer_at_their_exact_boundaries() {
    let binary = executable();
    let fresh = tempfile::tempdir().unwrap();
    let current = scope();
    let owner = Owner::create(&fresh.path().join("owner"), current).unwrap();
    let mut writer = Writer::launch(&owner, &binary, current, || Some(())).await.unwrap();

    let origin = target();
    let author = id();
    let delivery = |target, input| Command::Deliver { target, author, input };
    let continuation = |journal: u32| Target {
        command: id(), claim: id(), journal: journal.try_into().unwrap(), ..origin
    };
    assert!(matches!(writer.exchange(current, delivery(origin, Input::Prompt {
        text: "Synthetic prompt".into(),
    }), || Some(())).await, Ok(Some(Reply::Admit { .. }))));
    let Some(Reply::Request { call: original_call, .. }) =
        writer.exchange(current, Command::Admitted { target: origin }, || Some(())).await.unwrap()
    else {
        panic!("missing initial call proposal");
    };

    let steered = continuation(2);
    let steer = || Input::Steer { text: "Synthetic steer".into() };
    assert!(matches!(writer.exchange(current, delivery(steered, steer()), || Some(())).await,
        Ok(Some(Reply::Consume { .. }))));
    assert!(matches!(writer.exchange(current, Command::Status { target: steered }, || Some(())).await,
        Ok(Some(Reply::Disposition { state: State::Unknown, .. }))));
    let Some(Reply::Request { call: replacement, .. }) =
        writer.exchange(current, Command::Admitted { target: steered }, || Some(())).await.unwrap()
    else {
        panic!("missing replacement call proposal");
    };
    assert!(replacement != original_call);
    assert!(matches!(writer.exchange(current, delivery(continuation(3), steer()), || Some(())).await,
        Ok(Some(Reply::Refused { reason: Refusal::Unavailable, .. }))));

    let question = id();
    let choice = id();
    let version = 1.try_into().unwrap();
    assert!(matches!(writer.exchange(current, Command::Question {
        target: steered, call: replacement, question, version, choices: vec![choice, id()],
    }, || Some(())).await, Ok(Some(Reply::Waiting { question: returned, .. })) if returned == question));
    let answer = || Input::Answer { question, version, choice };
    let answered = continuation(3);
    for (target, input, refusal) in [
        (answered, Input::Answer { question, version, choice: id() }, Refusal::Unavailable),
        (answered, Input::Answer { question, version: 2.try_into().unwrap(), choice }, Refusal::Unavailable),
        (Target { audience: 2.try_into().unwrap(), ..answered }, answer(), Refusal::Stale),
        (Target { claim: origin.claim, ..answered }, answer(), Refusal::Stale),
    ] {
        assert!(matches!(writer.exchange(current, delivery(target, input), || Some(())).await,
            Ok(Some(Reply::Refused { reason, .. })) if std::mem::discriminant(&reason) == std::mem::discriminant(&refusal)));
    }
    let Some(Reply::Consume { event: consumption, .. }) =
        writer.exchange(current, delivery(answered, answer()), || Some(())).await.unwrap()
    else {
        panic!("missing answer consumption");
    };
    assert!(matches!(writer.exchange(current, delivery(continuation(4), answer()), || Some(())).await,
        Ok(Some(Reply::Refused { reason: Refusal::Unavailable, .. }))));
    let Some(Reply::Request { call: resumed, .. }) =
        writer.exchange(current, Command::Admitted { target: answered }, || Some(())).await.unwrap()
    else {
        panic!("missing continuation call proposal");
    };
    assert!(resumed != replacement && resumed != original_call);
    let Some(Reply::Publish { event, .. }) = writer.exchange(current, Command::Complete {
        target: answered, call: resumed, text: "Synthetic final".into(),
    }, || Some(())).await.unwrap() else {
        panic!("missing final output");
    };
    assert!(event != consumption);
    writer.exchange(current, Command::Committed { target: answered, event }, || Some(())).await.unwrap();
    assert!(matches!(writer.exchange(current, Command::Status { target: answered }, || Some(())).await,
        Ok(Some(Reply::Disposition { state: State::Settled, .. }))));
    writer.stop().await.unwrap();
}
