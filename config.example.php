<?php
/**
 * config.example.php - Example Centralized Configuration File
 *
 * This file serves as a template for config.php.
 * Copy this file to config.php and fill in the actual values.
 * config.php should NOT be committed to version control.
 */

// --- Database Configuration ---
define('DB_HOST', 'localhost');
define('DB_NAME', 'your_database_name');
define('DB_USER', 'your_db_username');
define('DB_PASS', 'your_db_password');

// --- HMAC Security Configuration ---
// This is a shared secret key used for HMAC authentication.
// It MUST be kept confidential and be the same across all frontend and backend components.
define('HMAC_SECRET', 'YOUR_VERY_STRONG_SHARED_SECRET_KEY_HERE_REPLACE_ME');
define('TIME_TOLERANCE_HOURS', 1); // Allowed clock skew in hours for HMAC timestamp validation (UTC)

// --- OpenAI API Configuration ---
define('OPENAI_API_KEY', 'YOUR_OPENAI_API_KEY_HERE');
define('OPENAI_MODEL', 'gpt-3.5-turbo'); // The specific OpenAI model to use.

// --- CORS Configuration ---
// For production, it's highly recommended to restrict this to your specific frontend domains
// Example: define('CORS_ALLOW_ORIGIN', 'https://your-frontend.com');
define('CORS_ALLOW_ORIGIN', '*'); // Allows all origins. Use with caution in production.

?>
