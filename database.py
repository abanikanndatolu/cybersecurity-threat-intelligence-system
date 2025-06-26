import sqlite3
import uuid
from datetime import datetime

DATABASE_NAME = "threat_intelligence.db"

def get_db_connection():
    """Establishes a connection to the SQLite database."""
    conn = sqlite3.connect(DATABASE_NAME)
    conn.row_factory = sqlite3.Row
    return conn

def init_database():
    """Initializes the database with the required tables."""
    conn = get_db_connection()
    cursor = conn.cursor()

    # Indicators of Compromise (IOCs)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS iocs (
            id TEXT PRIMARY KEY,
            value TEXT NOT NULL UNIQUE, -- The IOC itself (e.g., IP, domain, hash)
            type TEXT NOT NULL, -- e.g., ipv4, domain, md5, sha256, cve, url
            source TEXT, -- Where the IOC was found (e.g., RSS feed name, manual entry)
            first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            description TEXT,
            tags TEXT, -- Comma-separated tags
            confidence INTEGER DEFAULT 50, -- 0-100
            severity TEXT DEFAULT 'medium', -- low, medium, high, critical
            is_false_positive BOOLEAN DEFAULT FALSE,
            related_threat_actor_id TEXT, -- Link to threat actors table
            related_malware_id TEXT, -- Link to malware table
            FOREIGN KEY (related_threat_actor_id) REFERENCES threat_actors(id),
            FOREIGN KEY (related_malware_id) REFERENCES malware(id)
        )
    """)

    # Articles / Reports (from OSINT sources)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS articles (
            id TEXT PRIMARY KEY,
            title TEXT NOT NULL,
            url TEXT UNIQUE NOT NULL,
            source_name TEXT, -- e.g., "Krebs on Security", "Threatpost"
            published_date TIMESTAMP,
            content_summary TEXT,
            raw_content TEXT, -- Full content if available
            tags TEXT, -- Comma-separated tags
            processed BOOLEAN DEFAULT FALSE, -- Whether entities have been extracted
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # Entities (extracted from articles or manually added)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS entities (
            id TEXT PRIMARY KEY,
            value TEXT NOT NULL,
            type TEXT NOT NULL, -- e.g., organization, person, location, software
            source_article_id TEXT, -- Link to the article where it was found
            description TEXT,
            FOREIGN KEY (source_article_id) REFERENCES articles(id)
        )
    """)

    # Relationships (linking IOCs, articles, entities)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS relationships (
            id TEXT PRIMARY KEY,
            source_id TEXT NOT NULL,
            source_type TEXT NOT NULL, -- ioc, article, entity, threat_actor, malware
            target_id TEXT NOT NULL,
            target_type TEXT NOT NULL, -- ioc, article, entity, threat_actor, malware
            relationship_type TEXT NOT NULL, -- e.g., "related-to", "observed-in", "targets", "uses"
            description TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # Threat Actors
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS threat_actors (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL UNIQUE,
            aliases TEXT, -- Comma-separated
            description TEXT,
            motivation TEXT, -- e.g., financial, espionage, hacktivism
            sophistication TEXT, -- low, medium, high
            country_of_origin TEXT,
            observed_ttps TEXT, -- Comma-separated MITRE ATT&CK TTPs or similar
            first_seen TIMESTAMP,
            last_seen TIMESTAMP
        )
    """)

    # Malware
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS malware (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL UNIQUE,
            aliases TEXT, -- Comma-separated
            type TEXT, -- e.g., ransomware, trojan, spyware, RAT
            description TEXT,
            capabilities TEXT, -- Comma-separated
            delivery_vectors TEXT, -- Comma-separated
            first_seen TIMESTAMP,
            last_seen TIMESTAMP
        )
    """)

    # OSINT Data Sources (e.g., RSS feeds, API endpoints)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS data_sources (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL UNIQUE,
            type TEXT NOT NULL, -- e.g., rss, api, web_scrape
            url TEXT, -- URL for RSS or API endpoint
            api_key TEXT, -- Encrypted API key if needed
            last_polled TIMESTAMP,
            is_active BOOLEAN DEFAULT TRUE,
            polling_interval_minutes INTEGER DEFAULT 60, -- How often to check
            description TEXT
        )
    """)

    # Settings table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS settings (
            key TEXT PRIMARY KEY,
            value TEXT
        )
    """)
    # Default settings (can be expanded)
    default_settings = [
        ('virustotal_api_key', ''),
        ('shodan_api_key', ''),
        ('default_confidence', '50'),
        ('default_severity', 'medium')
    ]
    cursor.executemany("INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)", default_settings)

    conn.commit()
    conn.close()
    print("Database initialized successfully.")

# --- IOC Management --- #
def add_ioc(value, type, source="manual", description=None, tags=None, confidence=50, severity='medium'):
    conn = get_db_connection()
    cursor = conn.cursor()
    ioc_id = str(uuid.uuid4())
    now = datetime.now()
    try:
        cursor.execute("""
            INSERT INTO iocs (id, value, type, source, first_seen, last_seen, description, tags, confidence, severity)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (ioc_id, value, type, source, now, now, description, tags, confidence, severity))
        conn.commit()
        return ioc_id
    except sqlite3.IntegrityError: # Value is unique
        # Update last_seen if IOC already exists
        cursor.execute("UPDATE iocs SET last_seen = ? WHERE value = ?", (now, value))
        conn.commit()
        existing_ioc = cursor.execute("SELECT id FROM iocs WHERE value = ?", (value,)).fetchone()
        return existing_ioc['id'] if existing_ioc else None
    finally:
        conn.close()

def get_all_iocs(limit=100, offset=0):
    conn = get_db_connection()
    iocs = conn.execute("SELECT * FROM iocs ORDER BY last_seen DESC LIMIT ? OFFSET ?", (limit, offset)).fetchall()
    conn.close()
    return iocs

def get_ioc_by_value(value):
    conn = get_db_connection()
    ioc = conn.execute("SELECT * FROM iocs WHERE value = ?", (value,)).fetchone()
    conn.close()
    return ioc

def get_ioc_by_id(ioc_id):
    conn = get_db_connection()
    ioc = conn.execute("SELECT * FROM iocs WHERE id = ?", (ioc_id,)).fetchone()
    conn.close()
    return ioc

def update_ioc(ioc_id, updates):
    conn = get_db_connection()
    cursor = conn.cursor()
    fields = []
    values = []
    for key, value in updates.items():
        fields.append(f"{key} = ?")
        values.append(value)
    values.append(ioc_id)
    query = f"UPDATE iocs SET {', '.join(fields)}, last_seen = CURRENT_TIMESTAMP WHERE id = ?"
    cursor.execute(query, tuple(values))
    conn.commit()
    conn.close()

def delete_ioc(ioc_id):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM iocs WHERE id = ?", (ioc_id,))
    # Also delete related relationships
    cursor.execute("DELETE FROM relationships WHERE source_id = ? OR target_id = ?", (ioc_id, ioc_id))
    conn.commit()
    conn.close()

# --- Article Management --- #
def add_article(title, url, source_name, published_date=None, content_summary=None, raw_content=None, tags=None):
    conn = get_db_connection()
    cursor = conn.cursor()
    article_id = str(uuid.uuid4())
    try:
        cursor.execute("""
            INSERT INTO articles (id, title, url, source_name, published_date, content_summary, raw_content, tags)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (article_id, title, url, source_name, published_date, content_summary, raw_content, tags))
        conn.commit()
        return article_id
    except sqlite3.IntegrityError: # URL is unique
        existing_article = cursor.execute("SELECT id FROM articles WHERE url = ?", (url,)).fetchone()
        return existing_article['id'] if existing_article else None
    finally:
        conn.close()

def get_all_articles(limit=100, offset=0):
    conn = get_db_connection()
    articles = conn.execute("SELECT id, title, url, source_name, published_date, processed FROM articles ORDER BY published_date DESC, created_at DESC LIMIT ? OFFSET ?", (limit, offset)).fetchall()
    conn.close()
    return articles

def get_article_by_id(article_id):
    conn = get_db_connection()
    article = conn.execute("SELECT * FROM articles WHERE id = ?", (article_id,)).fetchone()
    conn.close()
    return article

def mark_article_processed(article_id):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("UPDATE articles SET processed = TRUE WHERE id = ?", (article_id,))
    conn.commit()
    conn.close()

# --- Data Source Management --- #
def add_data_source(name, type, url=None, api_key=None, polling_interval_minutes=60, description=None):
    conn = get_db_connection()
    cursor = conn.cursor()
    source_id = str(uuid.uuid4())
    try:
        cursor.execute("""
            INSERT INTO data_sources (id, name, type, url, api_key, polling_interval_minutes, description, is_active)
            VALUES (?, ?, ?, ?, ?, ?, ?, TRUE)
        """, (source_id, name, type, url, api_key, polling_interval_minutes, description))
        conn.commit()
        return source_id
    except sqlite3.IntegrityError: # Name is unique
        return None
    finally:
        conn.close()

def get_all_data_sources():
    conn = get_db_connection()
    sources = conn.execute("SELECT * FROM data_sources ORDER BY name").fetchall()
    conn.close()
    return sources

def get_active_data_sources():
    conn = get_db_connection()
    sources = conn.execute("SELECT * FROM data_sources WHERE is_active = TRUE ORDER BY name").fetchall()
    conn.close()
    return sources

def update_data_source_poll_time(source_id):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("UPDATE data_sources SET last_polled = CURRENT_TIMESTAMP WHERE id = ?", (source_id,))
    conn.commit()
    conn.close()

def toggle_data_source_activity(source_id, is_active):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("UPDATE data_sources SET is_active = ? WHERE id = ?", (is_active, source_id))
    conn.commit()
    conn.close()

def delete_data_source(source_id):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM data_sources WHERE id = ?", (source_id,))
    conn.commit()
    conn.close()

# --- Settings Management --- #
def get_setting(key):
    conn = get_db_connection()
    setting = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
    conn.close()
    return setting['value'] if setting else None

def update_setting(key, value):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("UPDATE settings SET value = ? WHERE key = ?", (value, key))
    if cursor.rowcount == 0:
        cursor.execute("INSERT INTO settings (key, value) VALUES (?,?)", (key,value))
    conn.commit()
    conn.close()

# --- Relationship Management --- #
def add_relationship(source_id, source_type, target_id, target_type, relationship_type, description=None):
    conn = get_db_connection()
    cursor = conn.cursor()
    rel_id = str(uuid.uuid4())
    try:
        cursor.execute("""
            INSERT INTO relationships (id, source_id, source_type, target_id, target_type, relationship_type, description)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (rel_id, source_id, source_type, target_id, target_type, relationship_type, description))
        conn.commit()
        return rel_id
    except Exception as e:
        print(f"Error adding relationship: {e}")
        return None
    finally:
        conn.close()

def get_relationships_for_item(item_id, item_type):
    conn = get_db_connection()
    # Find relationships where the item is either a source or a target
    rels = conn.execute("""
        SELECT * FROM relationships 
        WHERE (source_id = ? AND source_type = ?) OR (target_id = ? AND target_type = ?)
    """, (item_id, item_type, item_id, item_type)).fetchall()
    conn.close()
    return rels

# --- Generic Getters for Analytics/Dashboard --- #
def get_ioc_counts_by_type():
    conn = get_db_connection()
    counts = conn.execute("SELECT type, COUNT(*) as count FROM iocs GROUP BY type ORDER BY count DESC").fetchall()
    conn.close()
    return {row['type']: row['count'] for row in counts}

def get_recent_iocs(limit=10):
    conn = get_db_connection()
    iocs = conn.execute("SELECT value, type, source, first_seen FROM iocs ORDER BY first_seen DESC LIMIT ?", (limit,)).fetchall()
    conn.close()
    return iocs

def get_recent_articles(limit=10):
    conn = get_db_connection()
    articles = conn.execute("SELECT title, url, source_name, published_date FROM articles ORDER BY published_date DESC, created_at DESC LIMIT ?", (limit,)).fetchall()
    conn.close()
    return articles

if __name__ == '__main__':
    init_database()
    print("Database schema initialized/verified.")
    # Example usage:
    # add_data_source("Krebs on Security", "rss", "https://krebsonsecurity.com/feed/")
    # add_data_source("Threatpost", "rss", "https://threatpost.com/feed/")
    # print(get_all_data_sources())
    # print(get_setting('virustotal_api_key'))
    # update_setting('virustotal_api_key', 'test_key_123')
    # print(get_setting('virustotal_api_key'))


