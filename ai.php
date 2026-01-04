<?php
require_once 'config.php';

/**
 * ai.php - OpenAI GPT API Proxy
 *
 * This endpoint acts as a secure intermediary for frontend applications to
 * interact with the OpenAI GPT model. It centralizes API key management and
 * provides a controlled interface. Requests are secured using HMAC authentication.
 *
 * Configuration is now loaded from config.php.
 */

// --- CORS Headers ---
header("Access-Control-Allow-Origin: " . CORS_ALLOW_ORIGIN); // For production, restrict to specific origins (e.g., "https://your-frontend.com")
header("Access-Control-Allow-Methods: POST, OPTIONS"); // ai.php only accepts POST requests
header("Access-Control-Allow-Headers: Content-Type, X-Auth-Hash, X-Auth-Timestamp, Authorization"); // Include custom headers and Authorization if needed for future

// Handle preflight OPTIONS requests
if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
    http_response_code(200);
    exit();
}

// Set content type for JSON response
header("Content-Type: application/json");

// --- Helper Functions (Copied from db.php for self-containment) ---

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
    $totalHours = $diff->h + ($diff->days * 24); // Calculate total hours difference including days

    // Adjust for negative differences (if $receivedDt is in the future)
    if ($diff->invert) { // if $receivedDt is before $nowUtc, invert is 0; if $receivedDt is after $nowUtc, invert is 1
        $totalHours *= -1;
    }

    // Check if the absolute difference is within tolerance
    if (abs($totalHours) > $toleranceHours) {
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

$systemPrompt = $input['system_prompt'] ?? '';
$history = $input['history'] ?? [];
$lastMessage = $input['last_message'] ?? '';

if (empty($lastMessage)) {
    http_response_code(400);
    echo json_encode(['status' => 'error', 'message' => 'The "last_message" field is required.']);
    exit();
}

// 3. Prepare messages array for OpenAI API
$messages = [];
if (!empty($systemPrompt)) {
    $messages[] = ['role' => 'system', 'content' => $systemPrompt];
}
foreach ($history as $msg) {
    if (isset($msg['role']) && isset($msg['content'])) {
        $messages[] = ['role' => $msg['role'], 'content' => $msg['content']];
    }
}
$messages[] = ['role' => 'user', 'content' => $lastMessage];

// 4. Call OpenAI API
$ch = curl_init('https://api.openai.com/v1/chat/completions');
curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
curl_setopt($ch, CURLOPT_POST, true);
curl_setopt($ch, CURLOPT_HTTPHEADER, [
    'Content-Type: application/json',
    'Authorization: Bearer ' . OPENAI_API_KEY
]);
curl_setopt($ch, CURLOPT_POSTFIELDS, json_encode([
    'model' => OPENAI_MODEL,
    'messages' => $messages,
    'temperature' => 0.7 // Default temperature, can be made configurable
]));

$response = curl_exec($ch);
$httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
$curlError = curl_error($ch);
curl_close($ch);

if ($curlError) {
    error_log("OpenAI cURL Error: " . $curlError);
    http_response_code(500);
    echo json_encode(['status' => 'error', 'message' => 'Failed to connect to OpenAI API.', 'details' => $curlError]);
    exit();
}

$responseData = json_decode($response, true);

if ($httpCode !== 200) {
    error_log("OpenAI API Error (HTTP " . $httpCode . "): " . ($response ?? 'No response body'));
    http_response_code($httpCode);
    echo json_encode(['status' => 'error', 'message' => 'OpenAI API returned an error.', 'details' => $responseData['error']['message'] ?? 'Unknown error.']);
    exit();
}

if (!isset($responseData['choices'][0]['message']['content'])) {
    error_log("OpenAI API: Unexpected response structure: " . $response);
    http_response_code(500);
    echo json_encode(['status' => 'error', 'message' => 'Unexpected response from OpenAI API.']);
    exit();
}

echo json_encode([
    'status' => 'success',
    'response' => $responseData['choices'][0]['message']['content']
]);

?>
