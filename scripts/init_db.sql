-- Create users table
CREATE TABLE IF NOT EXISTS users (
    id SERIAL PRIMARY KEY,
    name VARCHAR(100) NOT NULL,
    email VARCHAR(150) UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    company VARCHAR(150),
    role VARCHAR(50) DEFAULT 'admin',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Create cloud_accounts table
CREATE TABLE IF NOT EXISTS cloud_accounts (
    id SERIAL PRIMARY KEY,
    user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
    cloud_type VARCHAR(20) CHECK (cloud_type IN ('private', 'public', 'hybrid')),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Create index for faster queries
CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);
CREATE INDEX IF NOT EXISTS idx_cloud_accounts_user_id ON cloud_accounts(user_id);

-- Insert sample admin user (password: admin123)
INSERT INTO users (name, email, password_hash, company, role)
VALUES (
    'Admin User', 
    'admin@autoguardian.com', 
    '$2b$12$6V4S8Qz9f8pY7Jq5X3b2fOe7wK9yZ1A2B3C4D5E6F7G8H9I0J1K2L3M4N5O6P7Q',
    'AutoGuardian Inc.', 
    'super_admin'
)
ON CONFLICT (email) DO NOTHING;