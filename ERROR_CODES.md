# Error Codes Reference

This document describes the error codes returned by the binary decryption service.

## Status Codes

| Code | Hex | Description |
|------|-----|-------------|
| 0x00 | 0 | Success |
| 0x01 | 1 | Invalid Decryption |
| 0x02 | 2 | Token Expired |
| 0x03 | 3 | Token Decode Error |
| 0x04 | 4 | Session Not Found |
| 0x05 | 5 | Decryption Failed |
| 0x06 | 6 | TID Mapping Error |
| 0x07 | 7 | No Mapping Found |

## Error Code Details

### 0x00 - Success
- The request was processed successfully
- TID was decrypted and mapped (if applicable)
- Response contains the final result

### 0x01 - Invalid Decryption
- The encrypted TID could not be decrypted properly
- The decrypted result doesn't meet validation criteria
- This indicates a problem with the encryption/decryption process

### 0x02 - Token Expired
- The JWT token used for authentication has expired
- Client needs to re-authenticate

### 0x03 - Token Decode Error
- The JWT token is malformed or invalid
- Client needs to re-authenticate

### 0x04 - Session Not Found
- The session ID provided in the request is not valid
- Client needs to re-authenticate

### 0x05 - Decryption Failed
- An unexpected error occurred during the decryption process
- This could be due to HSM issues, key problems, or other system errors

### 0x06 - TID Mapping Error
- An error occurred while trying to map the TID to a mapped_id
- This could be due to database connection issues, service disabled, or other mapping errors
- The service will not return the original TID in this case

### 0x07 - No Mapping Found
- The TID was successfully decrypted but no mapping was found in the database
- The service will not return the original TID in this case
- This indicates the TID is not registered in the its_vehicles table

## Response Format

All responses follow this format:
```
[2 bytes] Fixed Sync
[4 bytes] Message ID
[16 bytes] Result Data (mapped_id or zeros for errors)
[1 byte]  Status Code
[8 bytes] Timestamp
```

## Error Handling Behavior

- **Mapping Errors (0x06)**: Service returns error instead of original TID
- **No Mapping Found (0x07)**: Service returns error instead of original TID
- **All Other Errors**: Service returns error with appropriate status code

This ensures that clients always receive either a valid mapped_id or a clear error indication, never the original TID when mapping is expected.
