import os
from dotenv import load_dotenv

# Load environment variables from the .env file
load_dotenv(
    dotenv_path="C:\\Users\\karim\\Desktop\\EL-SEWEDY\\flask_app_hsm_interface\\binary-description-service-tcp-mapped-tid\\.env"
)

TEST_ENV = os.getenv("TEST_ENV")
TESTING = TEST_ENV == "True"
