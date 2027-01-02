# Security review: Kaizen for tenant data

Written by kai {{version}} on {{date}} from the files of this directory. kai pilot is offline: it sent no request and read no database.

- API: {{origin}}
- Source: {{source}}
- Tenant policy: revision {{revision}} in the saved setup. {{tables}} A tenant is the value of the column `{{column}}`.

## 1. Data boundary

```
 your network                                             Kaizen API
+---------------------------------------------+
|                                             |  question text, tenant ID
|  application ---> Kaizen SDK                |  schema metadata, tenant policy
|                     |                       |  meanings of codes
|                     |                     --+------------------------------>
|                     |                       |
|                     v                       |  verified SQL and its receipt
|                 SDK runner  <---------------+-------------------------------
|                     |                       |
|                     v                       |
|                 database                    |
|   rows stay on this side of the line        |
+---------------------------------------------+
```

Kaizen generates the SQL, checks it against the tenant policy and returns it. The runner of the SDK runs it on your own connection. Rows do not cross the line, and neither do the address and the password of your database.

Kaizen gives its model provider the question, the tenant ID and the names and types of your tables and columns.

## 2. What was sent

These are the request bodies that kai init, kai ticket, kai meanings push, kai ask and kai preview offered to a connection on this machine, from `{{ledger}}`.

{{totals}}

What this table does not say:

- The ledger holds no body of another command of kai, `kai scan`, `kai tenant-policy set` and `kai schema export` among them, of the dashboard or of any other client.
- An attempt without a reply may have reached the server in whole, in part or not at all.
- The kinds `mint`, `ask` and `verify` are counted by bytes only. Their bodies hold a tenant ID, a question or SQL, so the ledger keeps no digest of them.
- Each question of your application additionally sends its text and the tenant ID. Such a request is not in this ledger.

## 3. Controls of the runner

The SDK contract has the full rules: section "Tenant scoping and unanswered questions", paragraph "Verified runner" (`executeVerified`, `executeVerifiedResult` and their Go and Python forms).

- The runner refuses a reply before any database I/O unless it is completed, has a valid tenant scope that counts at least one table, and has a valid row limit of at most 1,000.
- The SQL must be one statement. The runner sends it unchanged and without parameters.
- It runs in a read-only transaction with a statement timeout: 5 seconds by default and 5 minutes at most.
- The runner counts the rows before any row reaches the application. More rows than the SQL allows fail the run, and no row is returned.
- A result comes back only after its transaction has ended without an error.
- On MySQL and MariaDB the runner refuses a server older than MySQL 8.0 or MariaDB 10.6, and the SQL modes that change what the SQL means.

With --db-env, kai ask, kai preview and kai ticket also compare your database with the saved setup before they run anything. Your application does not make that comparison. Give it a database role that can only read.

## 4. Isolation evidence

{{evidence}}

The public benchmark of tenant escapes, with its cases and its method: https://github.com/kaizen-ai-systems/sql-tenant-escape-bench

## 5. Compliance

There is no SOC 2 Type II report yet, and no HIPAA BAA is available.

| Topic | What it is | Status |
| --- | --- | --- |
| SOC 2 Type II and ISO 27001 | Independent third-party audit reports. | No report yet |
| HIPAA (PHI) and PCI DSS workloads | Regulated health or cardholder environments. | Unsupported (do not submit without separate signed agreement) |
