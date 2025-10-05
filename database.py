import os
import psycopg2
from psycopg2.extras import RealDictCursor
from contextlib import contextmanager
import logging

# Database configuration
DB_CONFIG = {
    'database': os.getenv('DB_NAME', 'darak_db'),
    'user': os.getenv('DB_USER', 'root'),
    'password': os.getenv('DB_PASSWORD', '0603'),
    'host': os.getenv('DB_HOST', 'localhost'),
    'port': int(os.getenv('DB_PORT', 5432))
}

# Set up logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

@contextmanager
def get_db_connection():
    """Context manager for database connections"""
    conn = None
    try:
        conn = psycopg2.connect(**DB_CONFIG)
        yield conn
    except psycopg2.Error as e:
        logger.error(f"Database connection error: {e}")
        raise
    finally:
        if conn:
            conn.close()

def get_mapped_id_by_tid(moi_tid):
    """
    Query the its_vehicles table to get mapped_id for a given moi_tid
    
    Args:
        moi_tid (str): The TID to look up
        
    Returns:
        str or None: The mapped_id if found, None otherwise
    """
    try:
        with get_db_connection() as conn:
            with conn.cursor(cursor_factory=RealDictCursor) as cursor:
                query = """
                SELECT mapped_id 
                FROM its_vehicles 
                WHERE moi_tid = %s
                """
                cursor.execute(query, (moi_tid,))
                result = cursor.fetchone()
                
                if result:
                    logger.info(f"Found mapped_id for TID {moi_tid}: {result['mapped_id']}")
                    return result['mapped_id']
                else:
                    logger.info(f"No mapped_id found for TID: {moi_tid}")
                    return None
                    
    except psycopg2.Error as e:
        logger.error(f"Database query error for TID {moi_tid}: {e}")
        return None
    except Exception as e:
        logger.error(f"Unexpected error querying TID {moi_tid}: {e}")
        return None

def test_connection():
    """Test database connection"""
    try:
        with get_db_connection() as conn:
            with conn.cursor() as cursor:
                cursor.execute("SELECT 1")
                result = cursor.fetchone()
                logger.info("Database connection successful")
                return True
    except Exception as e:
        logger.error(f"Database connection test failed: {e}")
        return False

if __name__ == "__main__":
    # Test the database connection
    if test_connection():
        print("Database connection successful!")
        
        # Test the TID mapping
        test_tid = "test_tid_123"
        mapped_id = get_mapped_id_by_tid(test_tid)
        print(f"Test TID '{test_tid}' -> Mapped ID: {mapped_id}")
    else:
        print("Database connection failed!")
