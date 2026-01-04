# Project Overview: Gemini CLI Backend

This project provides two core PHP-based API endpoints: `db.php` for controlled database interactions and `ai.php` for interfacing with the OpenAI GPT API. Both endpoints are designed to be accessible from various frontend clients (web, iOS, Android) and implement a shared, robust security mechanism based on HMAC.

## `db.php` - Database Interaction API

### Purpose
The `db.php` endpoint serves as a secure gateway for performing specific database operations. It is designed to allow safe `SELECT` and `INSERT` queries from frontend applications while strictly prohibiting potentially destructive operations like `UPDATE`, `DELETE`, or any other SQL command types.

### Functionality
- **Allowed Operations:**
    - `SELECT` queries: Frontend clients can send `SELECT` statements to retrieve data.
    - `INSERT` queries: Frontend clients can send `INSERT` statements to add new data.
- **Prohibited Operations:** All other SQL query types, including but not limited to `UPDATE`, `DELETE`, `CREATE`, `DROP`, `ALTER`, `TRUNCATE`, `REPLACE`, `CALL`, etc., are explicitly blocked and will result in an error response.
- **Security against SQL Injection:** All database interactions will use **prepared statements** to ensure that user-provided data is correctly parameterized and does not allow for SQL injection attacks.

### Request Format (Example)
```json
{
    "query": "SELECT * FROM users WHERE id = :id",
    "params": {
        "id": 123
    }
}
```
Or for an INSERT:
```json
{
    "query": "INSERT INTO products (name, price) VALUES (:name, :price)",
    "params": {
        "name": "New Product",
        "price": 29.99
    }
}
```
The query should always be a parameterized SQL string, and `params` should be an associative array mapping parameter names to their values.

### Response Format (Example)
**Success (SELECT):**
```json
{
    "status": "success",
    "data": [
        {"id": 1, "name": "User One"},
        {"id": 2, "name": "User Two"}
    ]
}
```
**Success (INSERT):**
```json
{
    "status": "success",
    "message": "Data inserted successfully",
    "last_insert_id": 5 // If applicable
}
```
**Error:**
```json
{
    "status": "error",
    "message": "Unauthorized query type or database error."
}
```

## `ai.php` - OpenAI GPT API Proxy

### Purpose
The `ai.php` endpoint acts as a secure intermediary for frontend applications to interact with the OpenAI GPT model. This centralizes API key management and provides a controlled interface for AI interactions.

### Functionality
- **OpenAI Model:** This endpoint is configured to use the `gpt-3.5-turbo` model by default. This can be easily configured to use other available models. (Note: `gpt-5-mini` is not a standard OpenAI model at the time of this documentation. If such a model becomes available, this can be updated).
- **Input Structure:** It expects a JSON payload that mirrors a typical OpenAI chat completion request, allowing for a system prompt, conversation history, and the latest user message.

### Request Format (Example)
```json
{
    "system_prompt": "You are a helpful assistant.",
    "history": [
        {"role": "user", "content": "Hello!"},
        {"role": "assistant", "content": "Hi there!"}
    ],
    "last_message": "Tell me a joke."
}
```

### Response Format (Example)
**Success:**
```json
{
    "status": "success",
    "response": "Why don't scientists trust atoms? Because they make up everything!"
}
```
**Error:**
```json
{
    "status": "error",
    "message": "OpenAI API error or invalid input."
}
```

## Shared Security Mechanism (HMAC Authentication)

### Overview
Both `db.php` and `ai.php` are secured using a **HMAC (Hash-based Message Authentication Code)** to ensure that only authorized requests are processed. This method uses a shared secret key, known only to the backend and trusted frontend components, to verify the integrity and authenticity of each request.

### Hash Key Generation
1.  **Timestamp String:** The core of the authentication token is a timestamp string in the format `cyd-YYYY-MM-DD-HH` (e.g., `cyd-2026-01-04-15` for January 4, 2026, 3 PM UTC). This string should be generated using the **current UTC time**.
2.  **Shared Secret:** A predefined, strong secret key (e.g., `YOUR_VERY_STRONG_SECRET_KEY_HERE`) is used. This key must be identical on both the frontend and backend but **must never be exposed in client-side public code**. For web applications, this would typically involve a server-side component generating the hash before sending the request to the PHP backend. For mobile apps, the secret would be embedded securely within the app.
3.  **HMAC Calculation:** The timestamp string is hashed using HMAC-SHA256 with the shared secret key.

    -   **Frontend (JavaScript Example):**
        ```javascript
        const timestamp = "cyd-YYYY-MM-DD-HH"; // Generated dynamically based on UTC
        const secret = "YOUR_VERY_STRONG_SECRET_KEY_HERE";
        const hmac = CryptoJS.HmacSHA256(timestamp, secret).toString(CryptoJS.enc.Hex);
        // Send 'hmac' in a custom header like 'X-Auth-Hash'
        ```
        *(Requires a crypto library like CryptoJS)*

    -   **Backend (PHP Example):**
        ```php
        $timestamp = "cyd-YYYY-MM-DD-HH"; // Generated dynamically based on UTC
        $secret = "YOUR_VERY_STRONG_SECRET_KEY_HERE";
        $hmac = hash_hmac('sha256', $timestamp, $secret);
        // Compare with received hash
        ```

### Authentication Process
1.  **Frontend:**
    -   Generates the `cyd-YYYY-MM-DD-HH` string based on the current UTC time.
    -   Calculates the HMAC-SHA256 of this string using the shared secret key.
    -   Sends this HMAC hash in a custom HTTP header (e.g., `X-Auth-Hash`) with every request to `db.php` or `ai.php`.
    -   Optionally, the raw timestamp string can also be sent in another header (e.g., `X-Auth-Timestamp`) to aid backend validation if a time-tolerance window is implemented.

2.  **Backend (`db.php`, `ai.php`):**
    -   Retrieves the `X-Auth-Hash` header from the incoming request.
    -   Generates its own `cyd-YYYY-MM-DD-HH` string based on the current UTC time.
    -   Calculates an expected HMAC-SHA256 hash using the same shared secret and its generated timestamp string.
    -   **Comparison:** Compares the received `X-Auth-Hash` with the locally calculated expected hash.
    -   **Time Tolerance (Recommended):** To account for minor clock skews between the client and server, the backend can calculate HMACs for the current hour, the previous hour, and possibly the next hour. If the received hash matches any of these, the request is considered valid. This prevents issues due to slight time differences.
    -   If the hashes match (within tolerance), the request is processed. Otherwise, an "Unauthorized" error is returned, and the request is aborted.

### Shared Secret Management
The shared secret key is critical for security. It should be:
-   A long, random, and complex string.
-   Stored securely on the backend (e.g., environment variable, secure configuration file, not directly in the code).
-   On the frontend, if it's a web application, the HMAC generation should ideally happen on a server-side component (e.g., a Node.js API gateway) before forwarding the request to PHP. For native mobile apps, it can be embedded in the compiled application but should still be treated with extreme care to prevent reverse engineering.

## Cross-Origin Resource Sharing (CORS)

To ensure that both `db.php` and `ai.php` can be accessed by frontend applications hosted on different domains, appropriate CORS headers will be set in both PHP files. This typically involves allowing requests from all origins (`*`) for development simplicity, but should be narrowed down to specific trusted origins in a production environment.

```php
header("Access-Control-Allow-Origin: *"); // Restrict to specific origins in production
header("Access-Control-Allow-Methods: GET, POST, OPTIONS");
header("Access-Control-Allow-Headers: Content-Type, X-Auth-Hash, X-Auth-Timestamp"); // Include custom headers
if ($_SERVER['REQUEST_METHOD'] == 'OPTIONS') {
    http_response_code(200);
    exit();
}
```
This ensures preflight OPTIONS requests are handled correctly and actual requests are allowed.