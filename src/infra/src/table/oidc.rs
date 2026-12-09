// Copyright 2026 OpenObserve Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

use config::{
    ider,
    meta::user::{UserRole, UserType},
    utils::str::is_valid_email,
};
use sea_orm::{
    ColumnTrait, ConnectionTrait, DbErr, EntityTrait, QueryFilter, QuerySelect, Set,
    TransactionTrait,
    sea_query::{Expr, Func, OnConflict, Query},
};
use serde::Serialize;

use super::{
    delete_returning_models,
    entity::{
        oidc_attempts as attempt, oidc_identities as identity, org_users as org_member,
        users as user,
    },
    sso_write_guard,
};
use crate::db::get_orm_client_rw;

const APPROVAL_TTL_MICROS: i64 = 15 * 60 * 1_000_000;
// New accounts must fit the users.email column on both supported metastore backends.
const USER_EMAIL_MAX_LEN: usize = 100;

pub type Attempt = attempt::Model;

pub struct Proof<'a> {
    pub issuer: &'a str,
    pub subject: &'a str,
    pub verified_email: Option<&'a str>,
    pub first_name: &'a str,
    pub last_name: &'a str,
}

#[derive(Debug, PartialEq, Eq)]
pub enum SignIn {
    Account(Principal),
    NeedsApproval,
    Refused,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Principal {
    pub user_id: String,
    pub generation: i64,
    pub email: String,
    pub first_name: String,
    pub last_name: String,
}

impl Principal {
    fn from_rows(binding: identity::Model, user: user::Model) -> Self {
        Self {
            user_id: binding.user_id,
            generation: binding.generation,
            email: user.email,
            first_name: user.first_name,
            last_name: user.last_name,
        }
    }
}

#[derive(Serialize)]
pub struct Approval {
    pub issuer: String,
    pub subject: String,
    pub expires_at: i64,
}

pub async fn save_attempt(value: Attempt, now: i64) -> Result<(), DbErr> {
    save_attempt_on(get_orm_client_rw().await, value, now).await
}

pub async fn take_attempt(
    state_digest: &str,
    browser_digest: &str,
    issuer: &str,
    now: i64,
) -> Result<Option<Attempt>, DbErr> {
    take_attempt_on(
        get_orm_client_rw().await,
        state_digest,
        browser_digest,
        issuer,
        now,
    )
    .await
}

pub async fn provision(proof: &Proof<'_>, now: i64) -> Result<SignIn, DbErr> {
    provision_on(get_orm_client_rw().await, proof, now).await
}

pub async fn pending_approvals(
    email: &str,
    issuer: &str,
    now: i64,
) -> Result<Vec<Approval>, DbErr> {
    let db = get_orm_client_rw().await;
    let Some(user) = ordinary_password_user(db, &email.to_ascii_lowercase()).await? else {
        return Ok(Vec::new());
    };
    let pending = identity::Entity::find()
        .filter(identity::Column::UserId.eq(user.id))
        .filter(identity::Column::Issuer.eq(issuer))
        .filter(identity::Column::Revoked.eq(false))
        .filter(identity::Column::ApprovalExpiresAt.gt(now))
        .all(db)
        .await?;
    Ok(pending
        .into_iter()
        .filter_map(|row| {
            Some(Approval {
                issuer: row.issuer,
                subject: row.subject,
                expires_at: row.approval_expires_at?,
            })
        })
        .collect())
}

pub async fn approve(issuer: &str, subject: &str, now: i64) -> Result<bool, DbErr> {
    approve_on(get_orm_client_rw().await, issuer, subject, now).await
}

pub async fn bound_account(
    user_id: &str,
    generation: i64,
    issuer: &str,
) -> Result<Option<Principal>, DbErr> {
    let db = get_orm_client_rw().await;
    let binding = active_identities()
        .filter(identity::Column::Issuer.eq(issuer))
        .filter(identity::Column::UserId.eq(user_id))
        .filter(identity::Column::Generation.eq(generation))
        .one(db)
        .await?;
    match binding {
        Some(binding) => Ok(eligible_account(db, &binding.user_id)
            .await?
            .map(|account| Principal::from_rows(binding, account))),
        None => Ok(None),
    }
}

pub async fn account_role(
    account: &Principal,
    issuer: &str,
    org: Option<&str>,
) -> Result<Option<UserRole>, DbErr> {
    account_role_on(get_orm_client_rw().await, account, issuer, org).await
}

pub async fn disable(issuer: &str, subject: &str) -> Result<bool, DbErr> {
    let result = identity::Entity::update_many()
        .col_expr(identity::Column::Revoked, Expr::value(true))
        .filter(identity::Column::Issuer.eq(issuer))
        .filter(identity::Column::Subject.eq(subject))
        .filter(identity::Column::Revoked.eq(false))
        .exec(get_orm_client_rw().await)
        .await?;
    Ok(result.rows_affected > 0)
}

pub async fn has_binding(user_id: &str) -> Result<bool, DbErr> {
    Ok(identity::Entity::find()
        .filter(identity::Column::UserId.eq(user_id))
        .filter(identity::Column::ApprovalExpiresAt.is_null())
        .one(get_orm_client_rw().await)
        .await?
        .is_some())
}

pub(super) fn active_account_ids() -> sea_orm::sea_query::SelectStatement {
    Query::select()
        .column(identity::Column::UserId)
        .from(identity::Entity)
        .and_where(identity::Column::ApprovalExpiresAt.is_null())
        .to_owned()
}

pub(super) async fn revoke_for_users_on<C: ConnectionTrait>(
    db: &C,
    user_ids: &[String],
) -> Result<bool, DbErr> {
    if user_ids.is_empty() {
        return Ok(false);
    }
    let result = identity::Entity::update_many()
        .col_expr(identity::Column::Revoked, Expr::value(true))
        .filter(identity::Column::UserId.is_in(user_ids.to_vec()))
        .filter(identity::Column::Revoked.eq(false))
        .exec(db)
        .await?;
    Ok(result.rows_affected > 0)
}

pub(super) async fn invalidate_orphans_on<C: ConnectionTrait>(
    db: &C,
    emails: &[String],
) -> Result<(), DbErr> {
    if emails.is_empty() {
        return Ok(());
    }
    let still_in_org = Query::select()
        .expr(Expr::val(1))
        .from(org_member::Entity)
        .and_where(
            Expr::col((org_member::Entity, org_member::Column::Email))
                .equals((user::Entity, user::Column::Email)),
        )
        .to_owned();
    let orphan_ids = Query::select()
        .column(user::Column::Id)
        .from(user::Entity)
        .and_where(
            Expr::expr(Func::lower(Expr::col(user::Column::Email)))
                .is_in(emails.iter().map(|email| email.to_ascii_lowercase())),
        )
        .and_where(Expr::exists(still_in_org).not())
        .to_owned();
    identity::Entity::update_many()
        .col_expr(
            identity::Column::Generation,
            Expr::col(identity::Column::Generation).add(1),
        )
        .filter(identity::Column::UserId.in_subquery(orphan_ids))
        .filter(identity::Column::ApprovalExpiresAt.is_null())
        .exec(db)
        .await?;
    Ok(())
}

async fn account_role_on<C: ConnectionTrait>(
    db: &C,
    account: &Principal,
    issuer: &str,
    org: Option<&str>,
) -> Result<Option<UserRole>, DbErr> {
    let binding = Query::select()
        .expr(Expr::val(1))
        .from(identity::Entity)
        .and_where(identity::Column::Issuer.eq(issuer))
        .and_where(identity::Column::UserId.eq(&account.user_id))
        .and_where(identity::Column::Generation.eq(account.generation))
        .and_where(identity::Column::Revoked.eq(false))
        .and_where(identity::Column::ApprovalExpiresAt.is_null())
        .to_owned();
    let mut query = org_member::Entity::find()
        .inner_join(user::Entity)
        .filter(user::Column::Id.eq(&account.user_id))
        .filter(user::Column::IsRoot.eq(false))
        .filter(org_member::Column::Email.eq(&account.email))
        .filter(
            org_member::Column::Role.is_in(
                [
                    UserRole::Admin,
                    UserRole::Editor,
                    UserRole::Viewer,
                    UserRole::User,
                ]
                .into_iter()
                .map(i16::from),
            ),
        )
        .filter(Expr::exists(binding));
    if let Some(org) = org {
        query = query.filter(org_member::Column::OrgId.eq(org));
    }
    Ok(query
        .one(db)
        .await?
        .map(|member| UserRole::from(member.role)))
}

async fn save_attempt_on<C: ConnectionTrait>(
    db: &C,
    value: Attempt,
    now: i64,
) -> Result<(), DbErr> {
    attempt::Entity::delete_many()
        .filter(attempt::Column::ExpiresAt.lte(now))
        .exec(db)
        .await?;
    attempt::Entity::insert(attempt::ActiveModel {
        state_digest: Set(value.state_digest),
        browser_digest: Set(value.browser_digest),
        issuer: Set(value.issuer),
        nonce: Set(value.nonce),
        verifier: Set(value.verifier),
        expires_at: Set(value.expires_at),
    })
    .exec(db)
    .await?;
    Ok(())
}

async fn take_attempt_on<C: ConnectionTrait>(
    db: &C,
    state_digest: &str,
    browser_digest: &str,
    issuer: &str,
    now: i64,
) -> Result<Option<Attempt>, DbErr> {
    let delete = attempt::Entity::delete_many()
        .filter(attempt::Column::StateDigest.eq(state_digest))
        .filter(attempt::Column::BrowserDigest.eq(browser_digest))
        .filter(attempt::Column::Issuer.eq(issuer))
        .filter(attempt::Column::ExpiresAt.gt(now));
    Ok(delete_returning_models(db, delete).await?.pop())
}

async fn provision_on<C: TransactionTrait>(
    db: &C,
    proof: &Proof<'_>,
    now: i64,
) -> Result<SignIn, DbErr> {
    if proof.subject.is_empty() || proof.subject.len() > 255 {
        return Ok(SignIn::Refused);
    }
    let txn = db.begin().await?;
    let key = (proof.issuer.to_owned(), proof.subject.to_owned());
    identity::Entity::delete_many()
        .filter(identity::Column::Issuer.eq(proof.issuer))
        .filter(identity::Column::Subject.eq(proof.subject))
        .filter(identity::Column::Revoked.eq(false))
        .filter(identity::Column::ApprovalExpiresAt.lte(now))
        .exec(&txn)
        .await?;
    let reserved = reserve(&txn, proof).await?;
    let result = match reserved {
        Some(id) => finish_provision(&txn, proof, &id, now).await?,
        None => read_binding(&txn, key).await?,
    };
    if result == SignIn::Refused {
        txn.rollback().await?;
    } else {
        txn.commit().await?;
    }
    Ok(result)
}

async fn reserve<C: ConnectionTrait>(db: &C, proof: &Proof<'_>) -> Result<Option<String>, DbErr> {
    let id = ider::ksuid();
    let inserted = identity::Entity::insert(identity::ActiveModel {
        issuer: Set(proof.issuer.into()),
        subject: Set(proof.subject.into()),
        user_id: Set(id.clone()),
        generation: Set(0),
        revoked: Set(false),
        approval_expires_at: Set(None),
    })
    .on_conflict(
        OnConflict::columns([identity::Column::Issuer, identity::Column::Subject])
            .do_nothing()
            .to_owned(),
    )
    .exec_without_returning(db)
    .await?;
    Ok((inserted == 1).then_some(id))
}

async fn finish_provision<C: ConnectionTrait>(
    db: &C,
    proof: &Proof<'_>,
    id: &str,
    now: i64,
) -> Result<SignIn, DbErr> {
    let Some(email) = proof
        .verified_email
        .map(|s| s.to_ascii_lowercase())
        .filter(|s| s.len() <= USER_EMAIL_MAX_LEN && is_valid_email(s))
    else {
        return Ok(SignIn::Refused);
    };
    sso_write_guard::lock_any_spelling(db, std::slice::from_ref(&email)).await?;
    let users = users_with_email(db, &email).await?;
    match users.as_slice() {
        [] => {
            let account = new_user(proof, id, &email, now);
            user::Entity::insert(account).exec(db).await?;
            Ok(SignIn::Account(Principal {
                user_id: id.into(),
                generation: 0,
                email,
                first_name: safe_name(proof.first_name),
                last_name: safe_name(proof.last_name),
            }))
        }
        [existing] if password_account(db, existing).await? => {
            pend_approval(db, proof, existing, now).await
        }
        _ => Ok(SignIn::Refused),
    }
}

async fn read_binding<C: ConnectionTrait>(db: &C, key: (String, String)) -> Result<SignIn, DbErr> {
    let Some(binding) = identity::Entity::find_by_id(key).one(db).await? else {
        return Ok(SignIn::Refused);
    };
    if binding.revoked {
        return Ok(SignIn::Refused);
    }
    match eligible_account(db, &binding.user_id).await? {
        Some(_) if binding.approval_expires_at.is_some() => Ok(SignIn::NeedsApproval),
        Some(account) => Ok(SignIn::Account(Principal::from_rows(binding, account))),
        None => Ok(SignIn::Refused),
    }
}

async fn pend_approval<C: ConnectionTrait>(
    db: &C,
    proof: &Proof<'_>,
    account: &user::Model,
    now: i64,
) -> Result<SignIn, DbErr> {
    identity::Entity::delete_many()
        .filter(identity::Column::UserId.eq(&account.id))
        .filter(identity::Column::Revoked.eq(false))
        .filter(identity::Column::ApprovalExpiresAt.lte(now))
        .exec(db)
        .await?;
    let taken = identity::Entity::find()
        .filter(identity::Column::UserId.eq(&account.id))
        .one(db)
        .await?
        .is_some();
    if taken {
        return Ok(SignIn::Refused);
    }
    identity::Entity::update_many()
        .col_expr(identity::Column::UserId, Expr::value(account.id.clone()))
        .col_expr(
            identity::Column::ApprovalExpiresAt,
            Expr::value(now.saturating_add(APPROVAL_TTL_MICROS)),
        )
        .filter(identity::Column::Issuer.eq(proof.issuer))
        .filter(identity::Column::Subject.eq(proof.subject))
        .exec(db)
        .await?;
    Ok(SignIn::NeedsApproval)
}

async fn approve_on<C: TransactionTrait>(
    db: &C,
    issuer: &str,
    subject: &str,
    now: i64,
) -> Result<bool, DbErr> {
    let txn = db.begin().await?;
    let Some(pending) = identity::Entity::find_by_id((issuer.to_owned(), subject.to_owned()))
        .filter(identity::Column::Revoked.eq(false))
        .filter(identity::Column::ApprovalExpiresAt.gt(now))
        .one(&txn)
        .await?
    else {
        return Ok(false);
    };
    let Some(account) = eligible_account(&txn, &pending.user_id).await? else {
        return Ok(false);
    };
    sso_write_guard::lock_any_spelling(&txn, std::slice::from_ref(&account.email)).await?;
    let attached = match ordinary_password_user(&txn, &account.email.to_ascii_lowercase()).await? {
        Some(current) if current.id == pending.user_id => {
            identity::Entity::update_many()
                .col_expr(
                    identity::Column::ApprovalExpiresAt,
                    Expr::value(Option::<i64>::None),
                )
                .filter(identity::Column::Issuer.eq(issuer))
                .filter(identity::Column::Subject.eq(subject))
                .filter(identity::Column::UserId.eq(&pending.user_id))
                .filter(identity::Column::ApprovalExpiresAt.gt(now))
                .filter(identity::Column::Revoked.eq(false))
                .exec(&txn)
                .await?
                .rows_affected
                == 1
        }
        _ => false,
    };
    txn.commit().await?;
    Ok(attached)
}

fn active_identities() -> sea_orm::Select<identity::Entity> {
    identity::Entity::find()
        .filter(identity::Column::Revoked.eq(false))
        .filter(identity::Column::ApprovalExpiresAt.is_null())
}

async fn eligible_account<C: ConnectionTrait>(
    db: &C,
    id: &str,
) -> Result<Option<user::Model>, DbErr> {
    match user::Entity::find_by_id(id).one(db).await? {
        Some(account) if !account.is_root && !is_service_account(db, &account.email).await? => {
            Ok(Some(account))
        }
        _ => Ok(None),
    }
}

async fn ordinary_password_user<C: ConnectionTrait>(
    db: &C,
    email: &str,
) -> Result<Option<user::Model>, DbErr> {
    let mut users = users_with_email(db, email).await?;
    if users.len() != 1 || !password_account(db, &users[0]).await? {
        return Ok(None);
    }
    Ok(users.pop())
}

async fn users_with_email<C: ConnectionTrait>(
    db: &C,
    email: &str,
) -> Result<Vec<user::Model>, DbErr> {
    user::Entity::find()
        .filter(Expr::expr(Func::lower(Expr::col(user::Column::Email))).eq(email))
        .limit(2)
        .all(db)
        .await
}

async fn password_account<C: ConnectionTrait>(
    db: &C,
    account: &user::Model,
) -> Result<bool, DbErr> {
    Ok(!account.is_root
        && !account.password.is_empty()
        && !UserType::from(account.user_type).is_external()
        && !is_service_account(db, &account.email).await?)
}

async fn is_service_account<C: ConnectionTrait>(db: &C, email: &str) -> Result<bool, DbErr> {
    Ok(org_member::Entity::find()
        .filter(org_member::Column::Email.eq(email))
        .select_only()
        .column(org_member::Column::Role)
        .into_tuple::<i16>()
        .all(db)
        .await?
        .into_iter()
        .map(UserRole::from)
        .any(|role| role.is_service_account()))
}

fn new_user(proof: &Proof<'_>, id: &str, email: &str, now: i64) -> user::ActiveModel {
    user::ActiveModel {
        id: Set(id.into()),
        email: Set(email.into()),
        first_name: Set(safe_name(proof.first_name)),
        last_name: Set(safe_name(proof.last_name)),
        password: Set(String::new()),
        salt: Set(String::new()),
        is_root: Set(false),
        password_ext: Set(None),
        user_type: Set(UserType::External.into()),
        created_at: Set(now),
        updated_at: Set(now),
        must_reset_password: Set(false),
        password_reset_reason: Set(None),
        flagged_at: Set(None),
        password_updated_at: Set(None),
    }
}

fn safe_name(name: &str) -> String {
    name.chars().filter(|c| !c.is_control()).take(64).collect()
}

#[cfg(test)]
mod tests {
    use sea_orm::{DatabaseConnection, PaginatorTrait, Schema};

    use super::*;

    const NOW: i64 = 20_000_000;

    fn proof(subject: &str) -> Proof<'_> {
        Proof {
            issuer: "https://issuer.example",
            subject,
            verified_email: Some("User@Example.net"),
            first_name: "First",
            last_name: "Last",
        }
    }

    async fn init(db: &DatabaseConnection) {
        let schema = Schema::new(db.get_database_backend());
        for table in [
            schema.create_table_from_entity(user::Entity),
            schema.create_table_from_entity(super::super::entity::organizations::Entity),
            schema.create_table_from_entity(org_member::Entity),
        ] {
            db.execute(db.get_database_backend().build(&table))
                .await
                .unwrap();
        }
        super::super::migration::create_oidc_tables(db)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn oidc_provisioning_respects_the_users_email_width() {
        for db in super::super::migration::sqlite_and_postgres_for_test("oidc_email_width").await {
            init(&db).await;
            if db.get_database_backend() == sea_orm::DbBackend::Postgres {
                db.execute_unprepared("ALTER TABLE users ALTER COLUMN email TYPE varchar(100)")
                    .await
                    .unwrap();
            }
            let domain = format!("@{}.example", "d".repeat(52));
            let local = "a".repeat(100 - domain.len());
            let email = format!("{local}{domain}");
            let too_long = format!("{local}b{domain}");
            let accepted_proof = Proof {
                verified_email: Some(&email),
                ..proof("email-at-storage-limit")
            };
            let rejected_proof = Proof {
                verified_email: Some(&too_long),
                ..proof("email-over-storage-limit")
            };

            let SignIn::Account(account) = provision_on(&db, &accepted_proof, NOW).await.unwrap()
            else {
                panic!("the longest storable email was refused");
            };
            assert_eq!(account.email, email);
            assert_eq!(
                provision_on(&db, &rejected_proof, NOW).await.unwrap(),
                SignIn::Refused
            );
            assert_eq!(user::Entity::find().count(&db).await.unwrap(), 1);
            assert_eq!(identity::Entity::find().count(&db).await.unwrap(), 1);
        }
    }

    #[tokio::test]
    async fn attempts_are_browser_bound_and_consumed_once() {
        for db in super::super::migration::sqlite_and_postgres_for_test("oidc_attempt").await {
            init(&db).await;
            let attempt = Attempt {
                state_digest: "state".into(),
                browser_digest: "browser".into(),
                issuer: proof("one").issuer.into(),
                nonce: "nonce".into(),
                verifier: "verifier".into(),
                expires_at: NOW + 1,
            };
            save_attempt_on(&db, attempt.clone(), NOW).await.unwrap();
            assert!(
                take_attempt_on(&db, "state", "other", &attempt.issuer, NOW)
                    .await
                    .unwrap()
                    .is_none()
            );
            assert_eq!(
                take_attempt_on(&db, "state", "browser", &attempt.issuer, NOW)
                    .await
                    .unwrap(),
                Some(attempt.clone())
            );
            assert!(
                take_attempt_on(&db, "state", "browser", &attempt.issuer, NOW)
                    .await
                    .unwrap()
                    .is_none()
            );
            save_attempt_on(&db, attempt.clone(), NOW).await.unwrap();
            assert!(
                take_attempt_on(&db, "state", "browser", &attempt.issuer, NOW + 1)
                    .await
                    .unwrap()
                    .is_none()
            );
        }
    }

    #[tokio::test]
    async fn concurrent_first_login_creates_one_unprivileged_user() {
        for db in super::super::migration::sqlite_and_postgres_for_test("oidc_signup").await {
            init(&db).await;
            let proof = proof("stable-subject");
            let (first, second) = tokio::join!(
                provision_on(&db, &proof, NOW),
                provision_on(&db, &proof, NOW)
            );
            let SignIn::Account(first) = first.unwrap() else {
                panic!("account expected")
            };
            let SignIn::Account(second) = second.unwrap() else {
                panic!("account expected")
            };
            assert_eq!(first.user_id, second.user_id);
            assert_eq!(first.email, "user@example.net");
            assert_eq!(user::Entity::find().count(&db).await.unwrap(), 1);
            assert_eq!(org_member::Entity::find().count(&db).await.unwrap(), 0);
            let db_user = user::Entity::find_by_id(first.user_id)
                .one(&db)
                .await
                .unwrap()
                .unwrap();
            assert!(db_user.password.is_empty());
            assert!(db_user.password_ext.is_none());
        }
    }

    #[tokio::test]
    async fn same_email_requires_approval_and_does_not_follow_a_recreated_row() {
        for db in super::super::migration::sqlite_and_postgres_for_test("oidc_approval").await {
            init(&db).await;
            let mut password_user = new_user(
                &proof("unused"),
                "password-account",
                "User@Example.net",
                NOW,
            );
            password_user.user_type = Set(UserType::Internal.into());
            password_user.password = Set("stored-password-hash".into());
            user::Entity::insert(password_user.clone())
                .exec(&db)
                .await
                .unwrap();
            let sign_in = proof("first-subject");
            assert_eq!(
                provision_on(&db, &sign_in, NOW).await.unwrap(),
                SignIn::NeedsApproval
            );
            assert_eq!(
                provision_on(&db, &proof("second-subject"), NOW)
                    .await
                    .unwrap(),
                SignIn::Refused
            );
            assert!(
                approve_on(&db, sign_in.issuer, sign_in.subject, NOW)
                    .await
                    .unwrap()
            );
            let SignIn::Account(linked) = provision_on(
                &db,
                &Proof {
                    verified_email: Some("renamed@elsewhere.net"),
                    ..sign_in
                },
                NOW,
            )
            .await
            .unwrap() else {
                panic!("approved account expected")
            };
            assert_eq!(linked.user_id, "password-account");
            assert_eq!(linked.email, "User@Example.net");
            user::Entity::delete_by_id(&linked.user_id)
                .exec(&db)
                .await
                .unwrap();
            password_user.id = Set("replacement-account".into());
            user::Entity::insert(password_user).exec(&db).await.unwrap();
            assert_eq!(
                provision_on(&db, &proof("first-subject"), NOW)
                    .await
                    .unwrap(),
                SignIn::Refused
            );
        }
    }

    #[tokio::test]
    async fn only_current_local_memberships_grant_the_bound_subject_access() {
        use super::super::entity::organizations;

        for db in super::super::migration::sqlite_and_postgres_for_test("oidc_membership").await {
            init(&db).await;
            let proof = proof("person");
            let SignIn::Account(account) = provision_on(&db, &proof, NOW).await.unwrap() else {
                panic!("account expected")
            };
            assert_eq!(
                account_role_on(&db, &account, proof.issuer, None)
                    .await
                    .unwrap(),
                None
            );
            organizations::Entity::insert(organizations::ActiveModel {
                identifier: Set("first".into()),
                org_name: Set("First".into()),
                org_type: Set(0),
                status: Set("active".into()),
                created_at: Set(NOW),
                updated_at: Set(NOW),
                deleted_at: Set(None),
                #[cfg(feature = "cloud")]
                trial_ends_at: Set(0),
            })
            .exec(&db)
            .await
            .unwrap();
            org_member::Entity::insert(org_member::ActiveModel {
                id: Set("membership".into()),
                email: Set(account.email.clone()),
                org_id: Set("first".into()),
                role: Set(UserRole::Admin.into()),
                token: Set("fixture-org-token".into()),
                rum_token: Set(None),
                created_at: Set(NOW),
                updated_at: Set(NOW),
                allow_static_token: Set(false),
            })
            .exec(&db)
            .await
            .unwrap();
            assert_eq!(
                account_role_on(&db, &account, proof.issuer, Some("first"))
                    .await
                    .unwrap(),
                Some(UserRole::Admin)
            );
            assert_eq!(
                account_role_on(&db, &account, proof.issuer, Some("other"))
                    .await
                    .unwrap(),
                None
            );
            let SignIn::Account(repeated) = provision_on(&db, &proof, NOW + 1).await.unwrap()
            else {
                panic!("account expected")
            };
            assert_eq!(account, repeated);
            assert_eq!(
                account_role_on(&db, &repeated, proof.issuer, Some("first"))
                    .await
                    .unwrap(),
                Some(UserRole::Admin)
            );
            revoke_for_users_on(&db, std::slice::from_ref(&account.user_id))
                .await
                .unwrap();
            assert_eq!(
                account_role_on(&db, &account, proof.issuer, Some("first"))
                    .await
                    .unwrap(),
                None
            );
        }
    }

    #[tokio::test]
    async fn membership_loss_changes_session_generation_and_deletion_blocks_jit() {
        for db in super::super::migration::sqlite_and_postgres_for_test("oidc_revoke").await {
            init(&db).await;
            let proof = proof("stable-subject");
            let SignIn::Account(account) = provision_on(&db, &proof, NOW).await.unwrap() else {
                panic!("account expected")
            };
            invalidate_orphans_on(&db, std::slice::from_ref(&account.email))
                .await
                .unwrap();
            let SignIn::Account(waiting) = provision_on(&db, &proof, NOW).await.unwrap() else {
                panic!("account expected")
            };
            assert_eq!(waiting.generation, account.generation + 1);
            assert_eq!(waiting.user_id, account.user_id);
            revoke_for_users_on(&db, &[account.user_id]).await.unwrap();
            assert_eq!(
                provision_on(&db, &proof, NOW + APPROVAL_TTL_MICROS)
                    .await
                    .unwrap(),
                SignIn::Refused
            );
        }
    }

    #[tokio::test]
    async fn failing_account_insert_rolls_back_the_binding() {
        for db in super::super::migration::sqlite_and_postgres_for_test("oidc_rollback").await {
            super::super::migration::create_oidc_tables(&db)
                .await
                .unwrap();
            assert!(provision_on(&db, &proof("one"), NOW).await.is_err());
            assert_eq!(identity::Entity::find().count(&db).await.unwrap(), 0);
        }
    }
}
