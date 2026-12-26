-- Hand-written DDL for Vikunja 2.9.1 (commit 69a5f97c).
-- Matches \d of public.migration, public.users, and public.api_tokens on a
-- PostgreSQL 18 database migrated by images/vikunja/Dockerfile.
-- Loads cleanly in PostgreSQL 18 as a plain database owner role without
-- superuser, createdb, or createrole.

CREATE TABLE public.migration (
    id VARCHAR(255),
    description VARCHAR(255)
);

CREATE TABLE public.users (
    id BIGSERIAL PRIMARY KEY,
    name TEXT,
    username VARCHAR(250) NOT NULL,
    password VARCHAR(250),
    email VARCHAR(250),
    pending_email VARCHAR(250),
    status INTEGER DEFAULT 0,
    is_admin BOOLEAN NOT NULL DEFAULT FALSE,
    avatar_provider VARCHAR(255),
    avatar_file_id BIGINT,
    issuer TEXT,
    subject TEXT,
    email_reminders_enabled BOOLEAN DEFAULT TRUE,
    discoverable_by_name BOOLEAN DEFAULT FALSE,
    discoverable_by_email BOOLEAN DEFAULT FALSE,
    overdue_tasks_reminders_enabled BOOLEAN DEFAULT TRUE,
    overdue_tasks_reminders_time VARCHAR(5) NOT NULL DEFAULT '09:00',
    default_project_id BIGINT,
    bot_owner_id BIGINT,
    week_start INTEGER,
    language VARCHAR(50),
    timezone VARCHAR(255),
    deletion_scheduled_at TIMESTAMP WITHOUT TIME ZONE,
    deletion_last_reminder_sent TIMESTAMP WITHOUT TIME ZONE,
    frontend_settings JSON,
    extra_settings_links JSON,
    export_file_id BIGINT,
    created TIMESTAMP WITHOUT TIME ZONE NOT NULL,
    updated TIMESTAMP WITHOUT TIME ZONE NOT NULL
);

CREATE UNIQUE INDEX "UQE_users_id" ON public.users (id);
CREATE UNIQUE INDEX "UQE_users_username" ON public.users (username);
CREATE INDEX "IDX_users_avatar_file_id" ON public.users (avatar_file_id);
CREATE INDEX "IDX_users_bot_owner_id" ON public.users (bot_owner_id);
CREATE INDEX "IDX_users_default_project_id" ON public.users (default_project_id);
CREATE INDEX "IDX_users_discoverable_by_email" ON public.users (discoverable_by_email);
CREATE INDEX "IDX_users_discoverable_by_name" ON public.users (discoverable_by_name);
CREATE INDEX "IDX_users_export_file_id" ON public.users (export_file_id);
CREATE INDEX "IDX_users_overdue_tasks_reminders_enabled"
    ON public.users (overdue_tasks_reminders_enabled);

CREATE TABLE public.api_tokens (
    id BIGSERIAL PRIMARY KEY,
    title VARCHAR(255) NOT NULL,
    token_salt VARCHAR(255),
    token_hash VARCHAR(255),
    token_last_eight VARCHAR(8),
    token_sha256 VARCHAR(64),
    permissions JSON NOT NULL,
    expires_at TIMESTAMP WITHOUT TIME ZONE NOT NULL,
    created TIMESTAMP WITHOUT TIME ZONE NOT NULL,
    owner_id BIGINT NOT NULL
);

CREATE UNIQUE INDEX "UQE_api_tokens_id" ON public.api_tokens (id);
CREATE UNIQUE INDEX "UQE_api_tokens_token_hash" ON public.api_tokens (token_hash);
CREATE UNIQUE INDEX "UQE_api_tokens_token_sha256" ON public.api_tokens (token_sha256);
CREATE INDEX "IDX_api_tokens_token_last_eight" ON public.api_tokens (token_last_eight);
