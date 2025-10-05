import logging
from database import get_mapped_id_by_tid

# Set up logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

class TIDMappingService:
    """
    Service to map decrypted TIDs to mapped_ids from the its_vehicles table
    """
    
    def __init__(self):
        self.enabled = True
        logger.info("TID Mapping Service initialized")
    
    def map_tid_to_mapped_id(self, decrypted_tid):
        """
        Map a decrypted TID to its corresponding mapped_id
        
        Args:
            decrypted_tid (str): The decrypted TID to map
            
        Returns:
            dict: Contains the original TID, mapped_id, mapping status, and error info
        """
        try:
            if not self.enabled:
                logger.info("TID mapping service is disabled")
                return {
                    'original_tid': decrypted_tid,
                    'mapped_id': None,
                    'is_mapped': False,
                    'mapping_error': 'TID mapping service is disabled',
                    'is_error': True
                }
            
            # Clean the TID (remove any whitespace, convert to string)
            clean_tid = str(decrypted_tid).strip()
            
            if not clean_tid:
                logger.error("Empty TID provided for mapping")
                return {
                    'original_tid': decrypted_tid,
                    'mapped_id': None,
                    'is_mapped': False,
                    'mapping_error': 'Empty TID provided',
                    'is_error': True
                }
            
            # Query the database for mapped_id
            mapped_id = get_mapped_id_by_tid(clean_tid)
            
            if mapped_id:
                logger.info(f"Successfully mapped TID '{clean_tid}' to mapped_id '{mapped_id}'")
                return {
                    'original_tid': decrypted_tid,
                    'mapped_id': mapped_id,
                    'is_mapped': True,
                    'mapping_error': None,
                    'is_error': False
                }
            else:
                logger.warning(f"No mapping found for TID '{clean_tid}'")
                return {
                    'original_tid': decrypted_tid,
                    'mapped_id': None,
                    'is_mapped': False,
                    'mapping_error': f'No mapping found for TID: {clean_tid}',
                    'is_error': True
                }
                
        except Exception as e:
            logger.error(f"Error mapping TID '{decrypted_tid}': {e}")
            return {
                'original_tid': decrypted_tid,
                'mapped_id': None,
                'is_mapped': False,
                'mapping_error': str(e),
                'is_error': True
            }
    
    def enable_mapping(self):
        """Enable TID mapping"""
        self.enabled = True
        logger.info("TID mapping enabled")
    
    def disable_mapping(self):
        """Disable TID mapping"""
        self.enabled = False
        logger.info("TID mapping disabled")
    
    def is_enabled(self):
        """Check if TID mapping is enabled"""
        return self.enabled

# Global instance
tid_mapping_service = TIDMappingService()

def get_tid_mapping_service():
    """Get the global TID mapping service instance"""
    return tid_mapping_service
