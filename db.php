<?php
require_once 'config.php';

/**
 * db.php - Database Interaction API
 *
 * This endpoint provides a secure interface for performing SELECT and INSERT
 * SQL queries. It strictly prohibits UPDATE, DELETE, and other potentially
 * destructive operations. All interactions are secured using HMAC authentication
 * and parameterized queries to prevent SQL injection.
 *
 * Configuration is now loaded from config.php.
 */

// --- CORS Headers ---
header("Access-Control-Allow-Origin: " . CORS_ALLOW_ORIGIN); // For production, restrict to specific origins (e.g., "https://your-frontend.com")
header("Access-Control-Allow-Methods: POST, OPTIONS"); // db.php only accepts POST requests for queries
header("Access-Control-Allow-Headers: Content-Type, X-Auth-Hash, X-Auth-Timestamp");

// Handle preflight OPTIONS requests
if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
    http_response_code(200);
    exit();
}

// Set content type for JSON response
header("Content-Type: application/json");

// --- Helper Functions ---

/**
 * Validates the incoming request using HMAC authentication.
 *
 * @param string $secret The shared secret key.
 * @param int $toleranceHours Allowed time deviation in hours for the timestamp.
 * @return bool True if HMAC is valid, false otherwise.
 */
function validate_hmac(string $secret, int $toleranceHours): bool {
    $authHash = $_SERVER['HTTP_X_AUTH_HASH'] ?? '';
    $authTimestamp = $_SERVER['HTTP_X_AUTH_TIMESTAMP'] ?? '';

    if (empty($authHash) || empty($authTimestamp)) {
        error_log("HMAC Validation Failed: Missing X-Auth-Hash or X-Auth-Timestamp headers.");
        return false;
    }

    // Timestamp format: cyd-YYYY-MM-DD-HH
    if (!preg_match('/^cyd-(\d{4})-(\d{2})-(\d{2})-(\d{2})$/', $authTimestamp, $matches)) {
        error_log("HMAC Validation Failed: Invalid X-Auth-Timestamp format: " . $authTimestamp);
        return false;
    }

    $year = (int)$matches[1];
    $month = (int)$matches[2];
    $day = (int)$matches[3];
    $hour = (int)$matches[4];

    // Create a DateTime object for the received timestamp (always UTC)
    $receivedDt = DateTime::createFromFormat('Y-m-d-H', "$year-$month-$day-$hour", new DateTimeZone('UTC'));
    if ($receivedDt === false) {
        error_log("HMAC Validation Failed: Could not parse X-Auth-Timestamp: " . $authTimestamp);
        return false;
    }

    $nowUtc = new DateTime('now', new DateTimeZone('UTC'));

    // Check time tolerance
    $diff = $nowUtc->diff($receivedDt);
    $totalHours = $diff->h + ($diff->days * 24);

    if ($totalHours > $toleranceHours) {
        error_log("HMAC Validation Failed: Timestamp out of tolerance. Received: " . $authTimestamp . ", Server UTC: " . $nowUtc->format('cyd-Y-m-d-H') . ", Diff Hours: " . $totalHours);
        return false;
    }

    // Generate expected hash for the received timestamp
    $expectedHash = hash_hmac('sha256', $authTimestamp, $secret);

    // Use hash_equals for time-safe comparison
    if (!hash_equals($expectedHash, $authHash)) {
        error_log("HMAC Validation Failed: Hash mismatch. Received: " . $authHash . ", Expected: " . $expectedHash);
        return false;
    }

    return true;
}

// --- Main Logic ---

// 1. Authenticate Request
if (!validate_hmac(HMAC_SECRET, TIME_TOLERANCE_HOURS)) {
    http_response_code(401);
    echo json_encode(['status' => 'error', 'message' => 'Unauthorized: Invalid or missing authentication hash.']);
    exit();
}

// 2. Parse Request Body
$input = json_decode(file_get_contents('php://input'), true);

if (json_last_error() !== JSON_ERROR_NONE) {
    http_response_code(400);
    echo json_encode(['status' => 'error', 'message' => 'Invalid JSON input.']);
    exit();
}

$query = $input['query'] ?? null;
$params = $input['params'] ?? [];

if (empty($query)) {
    http_response_code(400);
    echo json_encode(['status' => 'error', 'message' => 'Query is required.']);
    exit();
}

// 3. Database Connection
try {
    $pdo = new PDO(
        "mysql:host=" . DB_HOST . ";dbname=" . DB_NAME . ";charset=utf8mb4",
        DB_USER,
        DB_PASS,
        [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            PDO::ATTR_EMULATE_PREPARES => false, // Disable emulation for security and consistency
        ]
    );
} catch (PDOException $e) {
    error_log("Database Connection Error: " . $e->getMessage());
    http_response_code(500);
    echo json_encode(['status' => 'error', 'message' => 'Database connection failed.']);
    exit();
}

// 4. Query Validation
$trimmedQuery = trim(strtoupper($query)); // Convert to uppercase for keyword check

if (strpos($trimmedQuery, 'SELECT') === 0) {
    $queryType = 'SELECT';
} elseif (strpos($trimmedQuery, 'INSERT') === 0) {
    $queryType = 'INSERT';
} else {
    http_response_code(403);
    echo json_encode(['status' => 'error', 'message' => 'Forbidden: Only SELECT and INSERT queries are allowed.']);
    exit();
}

// 5. Execute Query
try {
    $stmt = $pdo->prepare($query);

    // Bind parameters
    foreach ($params as $key => &$val) {
        // Determine PDO type dynamically for better parameter binding
        if (is_int($val)) {
            $type = PDO::PARAM_INT;
        } elseif (is_bool($val)) {
            $type = PDO::PARAM_BOOL;
        } elseif (is_null($val)) {
            $type = PDO::PARAM_NULL;
        } else {
            $type = PDO::PARAM_STR;
        }
        $stmt->bindParam(":$key", $val, $type);
    }

    $stmt->execute();

    if ($queryType === 'SELECT') {
        echo json_encode(['status' => 'success', 'data' => $stmt->fetchAll()]);
    } elseif ($queryType === 'INSERT') {
        echo json_encode(['status' => 'success', 'message' => 'Data inserted successfully.', 'last_insert_id' => $pdo->lastInsertId()]);
    }

} catch (PDOException $e) {
    error_log("Database Query Error: " . $e->getMessage() . " Query: " . $query);
    http_response_code(500);
    echo json_encode(['status' => 'error', 'message' => 'Database query failed.', 'details' => $e->getMessage()]);
    exit();
}

?>
