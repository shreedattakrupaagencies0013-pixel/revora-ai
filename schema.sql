
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS agencies (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  email TEXT NOT NULL UNIQUE,
  status TEXT NOT NULL DEFAULT 'active',
  plan TEXT NOT NULL DEFAULT 'free',
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  agency_id TEXT NOT NULL,
  name TEXT NOT NULL,
  email TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'agency_admin',
  created_at TEXT DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (agency_id) REFERENCES agencies(id)
);

CREATE TABLE IF NOT EXISTS businesses (
  id TEXT PRIMARY KEY,
  agency_id TEXT NOT NULL,
  name TEXT NOT NULL,
  google_review_link TEXT NOT NULL,
  category TEXT,
  contact TEXT,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (agency_id) REFERENCES agencies(id)
);

CREATE TABLE IF NOT EXISTS qr_codes (
  id TEXT PRIMARY KEY,
  agency_id TEXT NOT NULL,
  business_id TEXT NOT NULL,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (agency_id) REFERENCES agencies(id),
  FOREIGN KEY (business_id) REFERENCES businesses(id)
);

CREATE TABLE IF NOT EXISTS review_drafts (
  id TEXT PRIMARY KEY,
  agency_id TEXT NOT NULL,
  business_id TEXT NOT NULL,
  feedback TEXT NOT NULL,
  language TEXT NOT NULL,
  draft TEXT NOT NULL,
  rating INTEGER,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (agency_id) REFERENCES agencies(id),
  FOREIGN KEY (business_id) REFERENCES businesses(id)
);

CREATE TABLE IF NOT EXISTS subscriptions (
  id TEXT PRIMARY KEY,
  agency_id TEXT NOT NULL,
  plan TEXT NOT NULL DEFAULT 'free',
  status TEXT NOT NULL DEFAULT 'active',
  start_date TEXT,
  end_date TEXT,
  FOREIGN KEY (agency_id) REFERENCES agencies(id)
);

CREATE INDEX IF NOT EXISTS idx_users_agency
ON users(agency_id);

CREATE INDEX IF NOT EXISTS idx_businesses_agency
ON businesses(agency_id);

CREATE INDEX IF NOT EXISTS idx_qr_agency
ON qr_codes(agency_id);

CREATE INDEX IF NOT EXISTS idx_drafts_agency
ON review_drafts(agency_id);

-- =====================================
-- REVORA AI - DASHBOARD UPGRADE
-- =====================================

PRAGMA foreign_keys = ON;

-- 1. Business Status and Settings
CREATE TABLE IF NOT EXISTS business_settings (
  id TEXT PRIMARY KEY,
  business_id TEXT NOT NULL UNIQUE,
  status TEXT NOT NULL DEFAULT 'active',
  default_language TEXT DEFAULT 'Marathi',
  created_at TEXT DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (business_id) REFERENCES businesses(id)
);

-- 2. QR Code Tracking
CREATE TABLE IF NOT EXISTS qr_code_details (
  id TEXT PRIMARY KEY,
  qr_id TEXT NOT NULL UNIQUE,
  business_id TEXT NOT NULL,
  token TEXT NOT NULL UNIQUE,
  landing_url TEXT,
  scan_count INTEGER DEFAULT 0,
  status TEXT DEFAULT 'active',
  created_at TEXT DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (qr_id) REFERENCES qr_codes(id),
  FOREIGN KEY (business_id) REFERENCES businesses(id)
);

-- 3. QR Scan History
CREATE TABLE IF NOT EXISTS qr_scans (
  id TEXT PRIMARY KEY,
  qr_id TEXT NOT NULL,
  business_id TEXT NOT NULL,
  scanned_at TEXT DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (qr_id) REFERENCES qr_codes(id),
  FOREIGN KEY (business_id) REFERENCES businesses(id)
);

-- 4. Payment Records
CREATE TABLE IF NOT EXISTS payments (
  id TEXT PRIMARY KEY,
  agency_id TEXT NOT NULL,
  business_id TEXT,
  amount REAL NOT NULL,
  currency TEXT DEFAULT 'INR',
  payment_method TEXT,
  transaction_id TEXT,
  status TEXT NOT NULL DEFAULT 'pending',
  payment_date TEXT DEFAULT CURRENT_TIMESTAMP,
  expiry_date TEXT,
  notes TEXT,
  FOREIGN KEY (agency_id) REFERENCES agencies(id),
  FOREIGN KEY (business_id) REFERENCES businesses(id)
);

-- 5. Agency Settings
CREATE TABLE IF NOT EXISTS agency_settings (
  id TEXT PRIMARY KEY,
  agency_id TEXT NOT NULL UNIQUE,
  phone TEXT,
  logo_url TEXT,
  address TEXT,
  timezone TEXT DEFAULT 'Asia/Kolkata',
  created_at TEXT DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (agency_id) REFERENCES agencies(id)
);

-- 6. Activity Logs
CREATE TABLE IF NOT EXISTS activity_logs (
  id TEXT PRIMARY KEY,
  agency_id TEXT NOT NULL,
  user_id TEXT,
  action TEXT NOT NULL,
  details TEXT,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (agency_id) REFERENCES agencies(id),
  FOREIGN KEY (user_id) REFERENCES users(id)
);

-- 7. Dashboard Indexes
CREATE INDEX IF NOT EXISTS idx_business_status
ON business_settings(status);

CREATE INDEX IF NOT EXISTS idx_qr_business
ON qr_code_details(business_id);

CREATE INDEX IF NOT EXISTS idx_qr_token
ON qr_code_details(token);

CREATE INDEX IF NOT EXISTS idx_payment_agency
ON payments(agency_id);

CREATE INDEX IF NOT EXISTS idx_payment_status
ON payments(status);

CREATE INDEX IF NOT EXISTS idx_activity_agency
ON activity_logs(agency_id);

CREATE INDEX IF NOT EXISTS idx_scans_business
ON qr_scans(business_id);

-- =====================================
-- REVORA AI - AUTH & DASHBOARD TABLES
-- =====================================

PRAGMA foreign_keys = ON;

-- 1. Super Admin
CREATE TABLE IF NOT EXISTS super_admins (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  email TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);

-- 2. Login Sessions
CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,
  token_hash TEXT NOT NULL UNIQUE,
  user_id TEXT,
  super_admin_id TEXT,
  agency_id TEXT,
  role TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (user_id) REFERENCES users(id),
  FOREIGN KEY (super_admin_id) REFERENCES super_admins(id),
  FOREIGN KEY (agency_id) REFERENCES agencies(id)
);

-- 3. AI Usage Tracking
CREATE TABLE IF NOT EXISTS ai_usage (
  id TEXT PRIMARY KEY,
  agency_id TEXT NOT NULL,
  user_id TEXT,
  business_id TEXT,
  request_count INTEGER NOT NULL DEFAULT 1,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (agency_id) REFERENCES agencies(id),
  FOREIGN KEY (user_id) REFERENCES users(id),
  FOREIGN KEY (business_id) REFERENCES businesses(id)
);

-- 4. Plans
CREATE TABLE IF NOT EXISTS plans (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  price REAL NOT NULL DEFAULT 0,
  duration_days INTEGER NOT NULL DEFAULT 30,
  ai_limit INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'active',
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);

-- 5. User Settings
CREATE TABLE IF NOT EXISTS user_settings (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL UNIQUE,
  language TEXT DEFAULT 'Marathi',
  notifications INTEGER DEFAULT 1,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (user_id) REFERENCES users(id)
);

-- 6. Indexes
CREATE INDEX IF NOT EXISTS idx_sessions_token
ON sessions(token_hash);

CREATE INDEX IF NOT EXISTS idx_sessions_expiry
ON sessions(expires_at);

CREATE INDEX IF NOT EXISTS idx_ai_usage_agency
ON ai_usage(agency_id);

CREATE INDEX IF NOT EXISTS idx_ai_usage_business
ON ai_usage(business_id);

CREATE INDEX IF NOT EXISTS idx_plans_status
ON plans(status);
