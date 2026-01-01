-- Database schema cho IOC storage
-- PostgreSQL

CREATE TABLE IF NOT EXISTS iocs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    value VARCHAR(255) NOT NULL,
    type VARCHAR(50) NOT NULL,
    threat_type VARCHAR(50) NOT NULL,
    source VARCHAR(100) NOT NULL,
    sources JSONB DEFAULT '[]',
    source_id VARCHAR(255),
    confidence FLOAT DEFAULT 0.0,
    description TEXT,
    tags JSONB DEFAULT '[]',
    "references" JSONB DEFAULT '[]',
    source_metadata JSONB DEFAULT '{}',
    enrichment_data JSONB DEFAULT '{}',
    first_seen TIMESTAMP,
    last_seen TIMESTAMP,
    is_active BOOLEAN DEFAULT TRUE,
    to_ids BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    -- Unique constraint cho atomic upsert với ON CONFLICT
    CONSTRAINT iocs_value_type_unique UNIQUE (value, type)
);

-- Indexes
CREATE INDEX IF NOT EXISTS idx_iocs_value ON iocs(value);
CREATE INDEX IF NOT EXISTS idx_iocs_type ON iocs(type);
CREATE INDEX IF NOT EXISTS idx_iocs_source ON iocs(source);
CREATE INDEX IF NOT EXISTS idx_iocs_created_at ON iocs(created_at);
CREATE INDEX IF NOT EXISTS idx_iocs_threat_type ON iocs(threat_type);
CREATE INDEX IF NOT EXISTS idx_iocs_is_active ON iocs(is_active);
CREATE INDEX IF NOT EXISTS idx_iocs_to_ids ON iocs(to_ids);
CREATE INDEX IF NOT EXISTS idx_iocs_last_seen ON iocs(last_seen);

-- JSONB indexes cho tìm kiếm tags
CREATE INDEX IF NOT EXISTS idx_iocs_tags_gin ON iocs USING GIN (tags);
CREATE INDEX IF NOT EXISTS idx_iocs_source_metadata_gin ON iocs USING GIN (source_metadata);

