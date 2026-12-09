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

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager.create_table(attempts()).await?;
        manager.create_table(identities()).await?;
        manager
            .create_index(
                Index::create()
                    .name("oidc_attempts_expiry_idx")
                    .if_not_exists()
                    .table(Attempts::Table)
                    .col(Attempts::ExpiresAt)
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table(Identities::Table).to_owned())
            .await?;
        manager
            .drop_table(Table::drop().table(Attempts::Table).to_owned())
            .await
    }
}

#[derive(DeriveIden)]
enum Attempts {
    #[sea_orm(iden = "oidc_attempts")]
    Table,
    StateDigest,
    BrowserDigest,
    Issuer,
    Nonce,
    Verifier,
    ExpiresAt,
}

#[derive(DeriveIden)]
enum Identities {
    #[sea_orm(iden = "oidc_identities")]
    Table,
    Issuer,
    Subject,
    UserId,
    Generation,
    Revoked,
    ApprovalExpiresAt,
}

fn attempts() -> TableCreateStatement {
    Table::create()
        .if_not_exists()
        .table(Attempts::Table)
        .col(
            ColumnDef::new(Attempts::StateDigest)
                .string_len(64)
                .not_null()
                .primary_key(),
        )
        .col(
            ColumnDef::new(Attempts::BrowserDigest)
                .string_len(64)
                .not_null(),
        )
        .col(ColumnDef::new(Attempts::Issuer).text().not_null())
        .col(ColumnDef::new(Attempts::Nonce).text().not_null())
        .col(ColumnDef::new(Attempts::Verifier).text().not_null())
        .col(ColumnDef::new(Attempts::ExpiresAt).big_integer().not_null())
        .to_owned()
}

fn identities() -> TableCreateStatement {
    Table::create()
        .if_not_exists()
        .table(Identities::Table)
        .col(ColumnDef::new(Identities::Issuer).text().not_null())
        .col(ColumnDef::new(Identities::Subject).text().not_null())
        .col(
            ColumnDef::new(Identities::UserId)
                .string_len(27)
                .not_null()
                .unique_key(),
        )
        .col(
            ColumnDef::new(Identities::Generation)
                .big_integer()
                .not_null(),
        )
        .col(ColumnDef::new(Identities::Revoked).boolean().not_null())
        .col(ColumnDef::new(Identities::ApprovalExpiresAt).big_integer())
        .primary_key(
            Index::create()
                .col(Identities::Issuer)
                .col(Identities::Subject),
        )
        .to_owned()
}
