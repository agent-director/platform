# ADR 015: Outside Accounts

## Status
Accepted. The tables, the rules between them and the bundle format exist. Nothing connects an account to a real service yet and nothing calls a tool, so no account is used.

## Context
A project needs one tool as several accounts: a bot that reads issues and a person who answers them, or a work tracker and a private one. Before this decision a credential belonged to an owner or a project, and nothing recorded who an agent is in the other service. Three things could go wrong:

- An agent acts as the wrong account, because a tool picks whichever credential fits.
- Data that was read with a work account is written with a private one, or the other way round.
- One person's sign-in serves other people, through a shared definition or an imported bundle.

The rules had to land before the first release. The test for that was one question: would adding the rule later change what stored rows mean, or make a definition file that is already valid invalid? A binding that has a credential and no account could never be repaired by a migration, because nobody can tell afterwards whose it is.

## Decision
- **An account is a record of its own.** It has a provider, a kind (person, bot, service account), the user it represents if it is a person, and one data area. A credential that signs in to an outside service names its account. A credential of a project, or one that is made for a tool, always does, and in the second case the account is one of the tool's provider: nothing could use it otherwise. An account is not a sign-in to the platform.
- **Binding a tool binds its account.** Two accounts are two bindings with two names. A call names a binding and never an account, so nothing the agent reads can change which account a binding uses. Which of the project's bindings an agent calls is still its own choice.
- **A tool names its provider, and the account must match it.** The provider comes from the tool's author, so it is a claim and not a proof. Code that sends a credential has to check where it goes as well: the address of the tool, or the command that the platform starts for it.
- **Only a tool that runs on the platform has a provider.** So a tool in the sandbox gets no account and no credential, by a CHECK and a trigger and not by convention.
- **A binding with an account and no credential cannot be used.** Nothing searches the account for another credential. A binding stores whether it has one, so the worker can refuse a run in time without learning which account or credential it is.
- **An area limits which projects may use an account.** A project lists its areas. One is the normal case. More than one makes a mixed project, which is an explicit choice.
- **What identifies an account never changes.** Owner, provider, kind, represented user and area are fixed. An account that moves to another area is a new one, so data that was read before keeps its label.
- **Models never use an account's credential.** A logical model is shared across projects, so one person's credential would serve all of them.
- **An import that binds an account, or that gives a project an area so that it then has more than one, is a role grant.** It needs the flag and the hash of the list, also when the account has no credential yet.

The database holds the rules between tools, accounts, credentials, areas and models with constraints and triggers, also under concurrency. The importer asks for the role grants. That a call names a binding, and that a binding without a credential is not used, is up to the code that calls the tool. The database does not decide who may bind, connect or approve an account. That belongs to the API and to the code that sends a credential.

## Rejected
- **The account as a column of the credential.** Two credentials of one account, for example an API token and an OAuth client, would describe the same account twice and could disagree. An account also exists before it is connected.
- **Reusing `user_identities`.** Those rows say who someone is on the platform. An account says who an agent is elsewhere, and one user may have several with one service.
- **A unique rule on project, tool and account.** Two bindings of one tool and one account with different limits are useful, and a rule cannot be dropped after a release without a second release.
- **Composite foreign keys for "account, area and provider match".** They need a copy of the area and the provider on every binding, and every writer would have to fill in both. Locking triggers read the rows themselves.
- **A fixed list of providers.** Every new service would need a release of the platform.
- **Adding the accounts after the release.** The tables could wait. The rules between credentials, bindings and accounts could not.

## Consequences
- Every tool binding with a credential needs a provider, an account, an area and a project area first.
- A tool's provider is set before a credential is made for the tool. A tool whose provider was set wrongly needs a new integration, and credentials made for the old one do not move with it.
- `access` is stored before anything enforces it, and the account of a binding before anything uses it.
- A bundle names accounts, whom they represent and their areas. An export with `--kinds` can leave them out.
- Accounts keep their ids in every bundle, like credentials, because a secret is stored under its credential's id and for one account.
- Under `REPEATABLE READ` an area could be removed while a binding is being added. Writers use the default isolation level, and the code that sends a credential has to check the area again on every call.
