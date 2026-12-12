const express = require('express');
const path = require('path');
const { Pool } = require('pg');

const app = express();
const PORT = process.env.PORT || 3000;

app.use(express.json({ limit: '2mb' }));
app.use(express.static(path.join(__dirname, 'public')));

// PostgreSQL connection pool
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL && !process.env.DATABASE_URL.includes('localhost')
    ? { rejectUnauthorized: false }
    : false
});

// Initialize database table on startup
async function initDb() {
  if (!process.env.DATABASE_URL) {
    console.warn('Warning: DATABASE_URL not set. Running in memory-only fallback mode.');
    return;
  }
  await pool.query(`
    CREATE TABLE IF NOT EXISTS classification_logs (
      id SERIAL PRIMARY KEY,
      dataset_name VARCHAR(150) NOT NULL,
      department VARCHAR(80) NOT NULL,
      access_frequency VARCHAR(40) NOT NULL,
      sensitivity_level VARCHAR(30) NOT NULL,
      storage_tier VARCHAR(40) NOT NULL,
      detected_patterns TEXT NOT NULL,
      encryption_policy VARCHAR(120) NOT NULL,
      access_control VARCHAR(150) NOT NULL,
      residency_rule VARCHAR(150) NOT NULL,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
  `);
}

// In-memory storage fallback for local testing without PostgreSQL
let memoryLogs = [];

// Core sensitivity classification and cloud governance engine
function classifyDataset(text, frequency) {
  const findings = [];

  // 1. Malaysian NRIC format (YYMMDD-PB-###G)
  const nricRegex = /\b\d{6}-\d{2}-\d{4}\b/;
  if (nricRegex.test(text)) {
    findings.push('Malaysian NRIC Number (PII)');
  }

  // 2. Payment card digits (13-16 digits)
  const cardRegex = /\b(?:\d[ -]*?){13,16}\b/;
  if (cardRegex.test(text) && !nricRegex.test(text)) {
    findings.push('Payment Card Digits');
  }

  // 3. Restricted keywords
  const restrictedKeywords = /(password|secret[_\s]?key|api[_\s]?key|private[_\s]?key|medical record|diagnosis|passport)/i;
  if (restrictedKeywords.test(text)) {
    findings.push('Credentials / Health / Passport Data');
  }

  // 4. Confidential keywords
  const confidentialKeywords = /(salary|payroll|bank account|invoice|tax|financial|customer list|phone|email|address|pdpa)/i;
  if (confidentialKeywords.test(text)) {
    findings.push('Financial / Customer Contact Records');
  }

  // 5. Internal keywords
  const internalKeywords = /(internal|memo|sop|draft|meeting minutes|employee|department|project plan)/i;
  if (internalKeywords.test(text)) {
    findings.push('Internal Operational Content');
  }

  // Determine sensitivity level
  let sensitivity = 'Public';
  if (
    findings.includes('Malaysian NRIC Number (PII)') ||
    findings.includes('Payment Card Digits') ||
    findings.includes('Credentials / Health / Passport Data')
  ) {
    sensitivity = 'Restricted';
  } else if (findings.includes('Financial / Customer Contact Records')) {
    sensitivity = 'Confidential';
  } else if (findings.includes('Internal Operational Content')) {
    sensitivity = 'Internal';
  }

  if (findings.length === 0) {
    findings.push('No sensitive identifiers detected');
  }

  // Determine cloud storage tier based on access frequency
  let storageTier = 'Warm (Standard-IA)';
  if (frequency === 'Frequent') {
    storageTier = 'Hot (High-Throughput SSD)';
  } else if (frequency === 'Archival') {
    storageTier = 'Cold / Archive (Glacier Tier)';
  }

  // Map security, Zero-Trust DLP, and PDPA data residency policies
  const policyMap = {
    Restricted: {
      encryption: 'AES-256-GCM + Customer-Managed KMS + TLS 1.3',
      accessControl: 'Zero-Trust ABAC + MFA Required + DLP External Share Block',
      residency: 'PDPA 2010 Enforced: Malaysia / Singapore (ap-southeast) Region Only'
    },
    Confidential: {
      encryption: 'AES-256 Server-Side Encryption + TLS 1.3',
      accessControl: 'Role-Based Access Control (RBAC) + DLP Watermark & Masking',
      residency: 'PDPA 2010 Regulated: Approved Southeast Asia Cloud Region'
    },
    Internal: {
      encryption: 'AES-256 Standard Encryption at Rest + TLS',
      accessControl: 'Authenticated Organizational SSO + Department Read/Write',
      residency: 'Standard Regional Cloud Placement (Asia-Pacific)'
    },
    Public: {
      encryption: 'HTTPS / TLS in Transit (Optional Encryption at Rest)',
      accessControl: 'Public Read-Only CDN / Standard IAM Governance',
      residency: 'Global Cost-Optimized Cloud Region Allowed'
    }
  };

  return {
    sensitivity,
    storageTier,
    detectedPatterns: findings.join(', '),
    ...policyMap[sensitivity]
  };
}

// POST /api/classify - Analyze and persist dataset classification
app.post('/api/classify', async (req, res) => {
  try {
    const { datasetName, department, accessFrequency, content } = req.body;
    if (!content || !content.trim()) {
      return res.status(400).json({ error: 'Dataset content cannot be empty.' });
    }

    const name = (datasetName || 'Untitled_Dataset.txt').trim();
    const dept = (department || 'General').trim();
    const freq = (accessFrequency || 'Occasional').trim();
    const result = classifyDataset(content, freq);

    if (process.env.DATABASE_URL) {
      const insert = await pool.query(
        `INSERT INTO classification_logs
        (dataset_name, department, access_frequency, sensitivity_level, storage_tier, detected_patterns, encryption_policy, access_control, residency_rule)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
        RETURNING *`,
        [
          name,
          dept,
          freq,
          result.sensitivity,
          result.storageTier,
          result.detectedPatterns,
          result.encryption,
          result.accessControl,
          result.residency
        ]
      );
      return res.json(insert.rows[0]);
    } else {
      const record = {
        id: memoryLogs.length + 1,
        dataset_name: name,
        department: dept,
        access_frequency: freq,
        sensitivity_level: result.sensitivity,
        storage_tier: result.storageTier,
        detected_patterns: result.detectedPatterns,
        encryption_policy: result.encryption,
        access_control: result.accessControl,
        residency_rule: result.residency,
        created_at: new Date().toISOString()
      };
      memoryLogs.unshift(record);
      return res.json(record);
    }
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Classification failed.' });
  }
});

// GET /api/logs - Retrieve recent governance audit logs
app.get('/api/logs', async (req, res) => {
  try {
    if (process.env.DATABASE_URL) {
      const rows = await pool.query(
        'SELECT * FROM classification_logs ORDER BY created_at DESC LIMIT 20'
      );
      return res.json(rows.rows);
    }
    return res.json(memoryLogs.slice(0, 20));
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Failed to load audit logs.' });
  }
});

initDb()
  .then(() => {
    app.listen(PORT, () => {
      console.log(`CloudClassify server running on port ${PORT}`);
    });
  })
  .catch((err) => {
    console.error('Database initialization error:', err);
  });