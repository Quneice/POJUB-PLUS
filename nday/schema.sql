-- Nday 本地知识库索引与 POC 库（PostgreSQL 幂等 DDL，移植自 CTF-PENTEST nday/schema.sql）。
-- 原始复现库只读；POC 代码文件落在 data/nday/pocs/，元数据与运行记录存主库。

CREATE TABLE IF NOT EXISTS docs (
    id            BIGSERIAL PRIMARY KEY,
    source        TEXT NOT NULL CHECK (source IN ('writeup','template')),
    category      TEXT NOT NULL DEFAULT '',
    category_code TEXT NOT NULL DEFAULT '',
    vendor        TEXT NOT NULL DEFAULT '',
    vendor_code   TEXT NOT NULL DEFAULT '',
    title         TEXT NOT NULL DEFAULT '',
    cve           TEXT NOT NULL DEFAULT '',
    tags          TEXT NOT NULL DEFAULT '',
    rel_path      TEXT NOT NULL UNIQUE,
    size          BIGINT NOT NULL DEFAULT 0,
    mtime         BIGINT NOT NULL DEFAULT 0,
    body          TEXT NOT NULL DEFAULT '',
    excerpt       TEXT NOT NULL DEFAULT '',
    related_files TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX IF NOT EXISTS idx_nday_docs_category ON docs(category);
CREATE INDEX IF NOT EXISTS idx_nday_docs_vendor   ON docs(vendor);
CREATE INDEX IF NOT EXISTS idx_nday_docs_cve      ON docs(cve);
CREATE INDEX IF NOT EXISTS idx_nday_docs_mtime    ON docs(mtime DESC);

CREATE TABLE IF NOT EXISTS pocs (
    id            BIGSERIAL PRIMARY KEY,
    doc_id        BIGINT REFERENCES docs(id) ON DELETE SET NULL,
    name          TEXT NOT NULL,
    language      TEXT NOT NULL DEFAULT 'python',
    code_path     TEXT NOT NULL,
    code_hash     TEXT NOT NULL,
    status        TEXT NOT NULL CHECK (status IN ('draft','ready','disabled','invalid')),
    validation    TEXT NOT NULL DEFAULT '{}',
    source        TEXT NOT NULL DEFAULT 'ai',
    cve           TEXT NOT NULL DEFAULT '',
    product       TEXT NOT NULL DEFAULT '',
    category      TEXT NOT NULL DEFAULT '',
    category_code TEXT NOT NULL DEFAULT '',
    vendor        TEXT NOT NULL DEFAULT '',
    vendor_code   TEXT NOT NULL DEFAULT '',
    nd_code       TEXT NOT NULL DEFAULT '',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_run_at   TIMESTAMPTZ,
    run_count     INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_nday_pocs_doc    ON pocs(doc_id);
CREATE INDEX IF NOT EXISTS idx_nday_pocs_status ON pocs(status, id DESC);
CREATE INDEX IF NOT EXISTS idx_nday_pocs_cve    ON pocs(cve);
CREATE UNIQUE INDEX IF NOT EXISTS uq_nday_pocs_code_path ON pocs(code_path);

CREATE TABLE IF NOT EXISTS poc_runs (
    id           BIGSERIAL PRIMARY KEY,
    poc_id       BIGINT NOT NULL REFERENCES pocs(id) ON DELETE CASCADE,
    task_id      BIGINT,
    target       TEXT NOT NULL,
    status       TEXT NOT NULL CHECK (status IN ('running','ok','vulnerable','not_vulnerable','error','timeout','denied')),
    exit_code    INTEGER,
    stdout       TEXT NOT NULL DEFAULT '',
    stderr       TEXT NOT NULL DEFAULT '',
    evidence     TEXT NOT NULL DEFAULT '',
    traffic_hint TEXT NOT NULL DEFAULT '',
    started_at   TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    finished_at  TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_nday_runs_poc  ON poc_runs(poc_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_nday_runs_task ON poc_runs(task_id, id DESC);

CREATE TABLE IF NOT EXISTS generations (
    id            BIGSERIAL PRIMARY KEY,
    doc_id        BIGINT NOT NULL REFERENCES docs(id) ON DELETE CASCADE,
    status        TEXT NOT NULL CHECK (status IN ('queued','running','eligible','ineligible','invalid','failed')),
    missing       TEXT NOT NULL DEFAULT '[]',
    reason        TEXT NOT NULL DEFAULT '',
    poc_id        BIGINT REFERENCES pocs(id) ON DELETE SET NULL,
    nuclei_poc_id BIGINT,
    error         TEXT NOT NULL DEFAULT '',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    finished_at   TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_nday_generations_doc ON generations(doc_id, id DESC);

CREATE TABLE IF NOT EXISTS nday_meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL DEFAULT ''
);
