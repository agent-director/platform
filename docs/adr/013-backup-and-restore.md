# ADR 013: Backup and Restore

## Status
Accepted. `director-db backup dump` and `backup seal` implement the backup set described here, `director-db backup check` restores a fresh dump into a scratch database and compares every table and sequence, `director-db backup upload` uploads a sealed set to S3-compatible off-site storage (with `director-db backup probe-target` measuring a throwaway target bucket), and `director-db upgrade` marks a database as open and refuses one that a restore has not finished loading, or whose comment it cannot read. Everything else here is decided, not yet implemented: the schedule, the test of the off-site copy, the restore command, everything that sets the other two states of the mark, and what happens to runs, outside writes and outside accounts after a restore.

## Context
The platform's records are in one PostgreSQL server on one machine. Before a migration, the migrator dumps the database into RustFS on the same machine. That covers a bad upgrade, not the loss of the machine.

A backup counts only if it can be restored without the machine that made it, and a restored platform is not the platform it was. Work that was running did not finish, and an outside system may have moved on since the backup.

## Decision

### Targets
- At most **one hour** of work is lost with the machine. A backup runs every 30 minutes, not every 60, so that the loss stays near an hour even when one backup fails. The interval is a setting. Continuous archiving (WAL-G) is not used: it copies the whole server with Temporal's workflows and every password, restores only into the same major version, and needs internet access for the database pod.
- The platform is back within **one hour**, counted from a working, empty cluster, with one restore command.

### Where copies are
- Off-cluster copies go to **Backblaze B2**. A **Synology NAS fetches** the daily and monthly copies from there. The cluster holds no login for the NAS. Cloudflare R2 has no write-only access, and an archive tier that takes a day to read breaks the one-hour target.
- Every backup is kept 2 days, one a day for 30 days, and one a month for 12 months. The daily backups of the first three days of a month all go to the monthly bucket, so that one failed day does not cost the month. There are **three buckets**, one for each time, because the provider sets the default lock for each bucket and a write key can be limited to one. The provider deletes old copies, and nobody can delete one earlier: the lock is in compliance mode. Only closing the whole account removes everything, and the copy on the NAS is for that case.
- What B2 does with a write key, a lock and an expired file is taken from its documentation. It is **measured before the copies are relied on**: the write key and the lock with `backup probe-target`, above all that a stolen write key cannot remove or replace a locked version, and the removal of expired files separately, with a lifecycle rule.
- Pre-migration dumps stay in RustFS. They serve the rollback of one upgrade in a living cluster.

### What a backup is
- A backup is a **set**: `platform.dump.age`, `vikunja.dump.age` and `set.json.age`. An installation where the task tracker never ran has no `vikunja.dump.age`. `set.json.age` is uploaded last, so a set without it is incomplete and is ignored.
- Databases are encrypted with **`age`** for public keys, by the tool that already encrypts the pre-migration dumps, and for at least two recipients. With `restic` the cluster would hold a password that opens every old backup, and would need the right to delete. `restic` stays possible for the shadow repositories.
- The **private key never enters the cluster**, not even during a restore. The operator's computer decrypts and streams the dump into a short-lived pod.
- The count and the digest of every table come from **the dump's own snapshot**. One session locks the tables, exports its snapshot for `pg_dump`, and then counts and hashes. A row that is written meanwhile is in neither, so a restored table must give the same digest.

### Proof
- Once a day a fresh dump is restored inside the cluster, into a **scratch database** on the same server, and compared table by table. The scratch database and its own role are part of the Postgres cluster object, so no job needs superuser or Kubernetes rights, or a second database server.
- Every three months the operator tests the off-site copy with the real key and one command. An automatic test would need the private key in the cluster.
- There is no outside alarm service. Failed backups become visible when the platform has alerts. Until then the operator has to look.

### Restore
- A backup is loaded into a **new database beside the live one**, compared, and only then renamed into place. The old database stays, closed for connections, until the operator removes it. Dropping the live database first would reveal a wrong key when nothing is left.
- A **comment on the database** marks it as known and holds its state: open, being loaded by a restore, or locked for writes to outside systems. Only the owner of the database and a superuser can change it, so no login of the API or the workers can remove the lock. Loading a dump into a newly created database does not set the comment, so a restored database has none. The reverse is not certain: a database from before the mark existed has none either, nor has a copy made with `CREATE DATABASE ... TEMPLATE`. The migrator will treat every database that has a schema and no mark as restored, also one that never was: it closes interrupted runs and marks the database as locked for outside writes. Until that is built, it marks such a database as open, and a restore made before then is not noticed later. A dump must never create the platform database itself (`pg_dump --create`, `pg_restore --create`, `pg_dumpall`), because that sets the comment too. A table would need new rights and a turn on the baseline migration, which has one editor at a time, so backup and restore change no schema.
- Before the workers start after a restore, interrupted runs are closed and writes to outside systems are locked. Outside accounts are unusable until their owner confirms them, because the backup cannot know that one was disabled later. Saved browser sign-ins are deleted, because a restored row would find the earlier one by its id.
- A deleted project cannot be restored into the running platform. The importer takes records only into an empty database. An export of the project stays readable, and can be imported into a fresh installation.
- No store name is written out a second time, so that a store can move to another chart. Names, logins, certificates and network rules of Postgres and RustFS come from the shared chart helpers. The restore script cannot call a helper, so it reads the names from a ConfigMap that the chart renders.

### What survives

| State | After the loss of the machine |
|---|---|
| Platform database, Vikunja database | Restored from a set |
| Task results | Restored from a backup of their own. The feature that stores them is not finished without it |
| Key of the run-state bucket | Kept outside the cluster by the operator, because a restored cluster cannot read the details of a run without it. The bucket itself is disposable and needs no backup |
| Temporal's workflows | Lost on purpose: a restored workflow could repeat an outside action |
| Sandbox snapshots, the Agent Substrate database, Langfuse traces | Lost on purpose. The services start empty |
| The Tailscale volume, generated passwords and certificates | Lost on purpose, and created again |

### Rules for every other kind of backup
A later kind of backup, such as one for task results or shadow repositories, may use another tool. It must be:

1. encrypted for a key that is outside the cluster;
2. written with a key that cannot delete;
3. locked at the provider;
4. part of a restore test;
5. named in the recovery runbook, with its place in the restore order.

A backup of files that the database refers to is copied before the database, so that no restored row names a file that is missing. Such files are encrypted one by one, uploaded once, and checked after a restore.

## Consequences
- **Positive:** Losing the cluster or using a wrong decryption key leaves a good copy untouched. The code that checks a dump every day is the code that a real restore uses.
- **Positive:** No schema change is needed.
- **Negative:** Backups find loss, not corruption. A wrong value is backed up like a right one, and the way back is an older copy: half an hour, a day or a month before it.
- **Negative:** The two databases are dumped one after the other, for a large database minutes apart, so a task can be in one and not yet in the other. No foreign key joins them.
- **Negative:** A deleted project, or a secret that ended up in a stored event, stays in backups for up to 12 months. A restore brings it back into the live database, so a purge has to be repeated.
- **Negative:** Encryption with a public key proves nothing about the writer. Something in the cluster can upload a false backup. The locked older versions and the provider's own upload time are the protection.
- **Negative:** If both private keys are lost, no backup can be opened.
- **Negative:** A restore needs free space for a second copy of the databases, and the NAS may stand in the same building as the machine.
- **Negative:** The comment does not reveal a copy of the whole data directory, such as a volume snapshot, or tables reloaded inside the same database.
