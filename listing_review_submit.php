<?php
declare(strict_types=1);

if (session_status() !== PHP_SESSION_ACTIVE) {
    @session_start();
}

$root = __DIR__;
require_once $root . '/includes/listing_reviews.php';

function bv_listing_review_submit_redirect(string $url): void
{
    header('Location: ' . $url);
    exit;
}

function bv_listing_review_submit_fallback_listing_url(int $listingId, array $extra = []): string
{
    $base = 'listing.php';
    $params = ['id' => $listingId > 0 ? $listingId : null];

    foreach ($extra as $key => $value) {
        $params[$key] = $value;
    }

    return bv_listing_review_redirect_url($base, $params);
}

function bv_listing_review_submit_get_return_url(int $listingId): string
{
    $returnUrl = trim((string) ($_POST['return_url'] ?? ''));
    if ($returnUrl === '') {
        return bv_listing_review_submit_fallback_listing_url($listingId);
    }

    if (preg_match('/^https?:\/\//i', $returnUrl)) {
        return bv_listing_review_submit_fallback_listing_url($listingId);
    }

    if (strpos($returnUrl, 'javascript:') === 0) {
        return bv_listing_review_submit_fallback_listing_url($listingId);
    }

    return $returnUrl;
}

function bv_listing_review_submit_flash(array $data): void
{
    $_SESSION['listing_review_flash'] = $data;
}

function bv_listing_review_submit_login_url(string $returnUrl): string
{
    $candidates = [
        'login.php',
        'member/login.php',
    ];

    foreach ($candidates as $candidate) {
        $path = __DIR__ . '/' . $candidate;
        if (is_file($path)) {
            return bv_listing_review_redirect_url($candidate, ['redirect' => $returnUrl]);
        }
    }

    return bv_listing_review_redirect_url('login.php', ['redirect' => $returnUrl]);
}

function bv_listing_review_submit_detect_listing_exists(int $listingId): bool
{
    if ($listingId <= 0) {
        return false;
    }

    try {
        $row = bv_listing_reviews_query_one(
            "SELECT id
             FROM listings
             WHERE id = ?
             LIMIT 1",
            [$listingId]
        );

        return !empty($row);
    } catch (Throwable $e) {
        return true;
    }
}

function bv_listing_review_submit_detect_status_from_exception(Throwable $e): string
{
    $message = strtolower(trim($e->getMessage()));

    if ($message === '') {
        return 'error';
    }

    $pairs = [
        'duplicate' => 'duplicate',
        'unique' => 'duplicate',
        'csrf' => 'csrf',
        'token' => 'csrf',
        'bot' => 'bot_blocked',
        'honeypot' => 'bot_blocked',
        'too fast' => 'bot_blocked',
        'invalid rating' => 'invalid',
        'invalid listing' => 'invalid',
        'required' => 'invalid',
        'prepare failed' => 'db_error',
        'execute failed' => 'db_error',
        'database' => 'db_error',
    ];

    foreach ($pairs as $needle => $status) {
        if (strpos($message, $needle) !== false) {
            return $status;
        }
    }

    return 'error';
}

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    $listingId = isset($_GET['listing_id']) && is_numeric($_GET['listing_id']) ? (int) $_GET['listing_id'] : 0;
    bv_listing_review_submit_redirect(bv_listing_review_submit_fallback_listing_url($listingId, ['review' => 'invalid_method']));
}

$listingId = isset($_POST['listing_id']) && is_numeric($_POST['listing_id']) ? (int) $_POST['listing_id'] : 0;
$returnUrl = bv_listing_review_submit_get_return_url($listingId);
$userId = bv_listing_review_current_user_id();

if (!bv_listing_reviews_require_tables()) {
    bv_listing_review_submit_flash([
        'status' => 'db_missing',
        'message' => 'Review tables are not ready yet.',
        'old' => [
            'rating' => (string) ($_POST['rating'] ?? ''),
            'title' => trim((string) ($_POST['title'] ?? '')),
            'comment' => trim((string) ($_POST['comment'] ?? '')),
        ],
        'errors' => [],
    ]);
    bv_listing_review_submit_redirect(bv_listing_review_redirect_url($returnUrl, ['review' => 'db_missing']));
}

if ($listingId <= 0 || !bv_listing_review_submit_detect_listing_exists($listingId)) {
    bv_listing_review_submit_flash([
        'status' => 'invalid_listing',
        'message' => 'Listing not found.',
        'old' => [
            'rating' => (string) ($_POST['rating'] ?? ''),
            'title' => trim((string) ($_POST['title'] ?? '')),
            'comment' => trim((string) ($_POST['comment'] ?? '')),
        ],
        'errors' => [
            'listing_id' => 'Invalid listing.',
        ],
    ]);
    bv_listing_review_submit_redirect(bv_listing_review_redirect_url($returnUrl, ['review' => 'invalid_listing']));
}

if ($userId <= 0) {
    bv_listing_review_submit_flash([
        'status' => 'login_required',
        'message' => 'Please log in before submitting a review.',
        'old' => [
            'rating' => (string) ($_POST['rating'] ?? ''),
            'title' => trim((string) ($_POST['title'] ?? '')),
            'comment' => trim((string) ($_POST['comment'] ?? '')),
        ],
        'errors' => [],
    ]);
    bv_listing_review_submit_redirect(bv_listing_review_submit_login_url($returnUrl));
}

$csrfToken = (string) ($_POST['csrf_token'] ?? '');
if (!bv_listing_review_verify_csrf($csrfToken, 'listing_review_form')) {
    bv_listing_review_submit_flash([
        'status' => 'csrf',
        'message' => 'Security token mismatch. Please refresh the page and try again.',
        'old' => [
            'rating' => (string) ($_POST['rating'] ?? ''),
            'title' => trim((string) ($_POST['title'] ?? '')),
            'comment' => trim((string) ($_POST['comment'] ?? '')),
        ],
        'errors' => [
            'csrf' => 'Invalid security token.',
        ],
    ]);
    bv_listing_review_submit_redirect(bv_listing_review_redirect_url($returnUrl, ['review' => 'csrf']));
}

$honeypot = (string) ($_POST['website'] ?? ($_POST['bot_honeypot'] ?? ''));
if (bv_listing_review_honeypot_hit($honeypot)) {
    bv_listing_review_submit_flash([
        'status' => 'bot_blocked',
        'message' => 'Review submission was blocked.',
        'old' => [],
        'errors' => [],
    ]);
    bv_listing_review_submit_redirect(bv_listing_review_redirect_url($returnUrl, ['review' => 'bot_blocked']));
}

$startedAt = $_POST['form_started_at'] ?? '';
if (bv_listing_review_is_too_fast($startedAt, 3, 'listing_review_form')) {
    bv_listing_review_submit_flash([
        'status' => 'bot_blocked',
        'message' => 'Review submission was too fast. Please try again.',
        'old' => [
            'rating' => (string) ($_POST['rating'] ?? ''),
            'title' => trim((string) ($_POST['title'] ?? '')),
            'comment' => trim((string) ($_POST['comment'] ?? '')),
        ],
        'errors' => [
            'form' => 'Submission was too fast.',
        ],
    ]);
    bv_listing_review_submit_redirect(bv_listing_review_redirect_url($returnUrl, ['review' => 'bot_blocked']));
}

$ratingInput = $_POST['rating'] ?? '';
$titleInput = $_POST['title'] ?? '';
$commentInput = $_POST['comment'] ?? '';

$validation = bv_listing_review_validate($ratingInput, $titleInput, $commentInput);
if (empty($validation['ok'])) {
    bv_listing_review_submit_flash([
        'status' => 'invalid',
        'message' => 'Please correct the highlighted review fields.',
        'old' => [
            'rating' => (string) $ratingInput,
            'title' => (string) ($validation['title'] ?? trim((string) $titleInput)),
            'comment' => (string) ($validation['comment'] ?? trim((string) $commentInput)),
        ],
        'errors' => (array) ($validation['errors'] ?? []),
    ]);
    bv_listing_review_submit_redirect(bv_listing_review_redirect_url($returnUrl, ['review' => 'invalid']));
}

$existingReview = bv_listing_reviews_query_one(
    "SELECT id
     FROM listing_reviews
     WHERE listing_id = ?
       AND user_id = ?
     LIMIT 1",
    [$listingId, $userId]
);

if (!empty($existingReview)) {
    bv_listing_review_submit_flash([
        'status' => 'duplicate',
        'message' => 'You have already reviewed this listing.',
        'old' => [
            'rating' => (string) $ratingInput,
            'title' => (string) ($validation['title'] ?? ''),
            'comment' => (string) ($validation['comment'] ?? ''),
        ],
        'errors' => [
            'duplicate' => 'You already reviewed this listing.',
        ],
    ]);
    bv_listing_review_submit_redirect(bv_listing_review_redirect_url($returnUrl, ['review' => 'duplicate']));
}

try {
    $isVerifiedBuyer = bv_listing_review_is_verified_buyer($listingId, $userId) ? 1 : 0;

    $reviewId = bv_listing_review_insert([
        'listing_id' => $listingId,
        'user_id' => $userId,
        'rating' => (int) ($validation['rating'] ?? 0),
        'title' => (string) ($validation['title'] ?? ''),
        'comment' => (string) ($validation['comment'] ?? ''),
        'status' => 'approved',
        'is_verified_buyer' => $isVerifiedBuyer,
        'review_source' => 'web',
        'ip_address' => bv_listing_review_client_ip(),
        'user_agent' => bv_listing_review_user_agent(),
        'bot_honeypot' => '',
    ]);

    if ($reviewId > 0) {
        bv_listing_review_log_status_change(
            $reviewId,
            null,
            'approved',
            'Review submitted and auto-approved from listing review form.',
            $userId,
            'user'
        );
    }

    unset($_SESSION['_listing_review_started_at']['listing_review_form']);

    bv_listing_review_submit_flash([
        'status' => 'submitted',
        'message' => 'Your review has been published successfully.',
        'old' => [],
        'errors' => [],
        'review_id' => $reviewId,
    ]);

    bv_listing_review_submit_redirect(bv_listing_review_redirect_url($returnUrl, ['review' => 'submitted']));
} catch (Throwable $e) {
    $status = bv_listing_review_submit_detect_status_from_exception($e);

    bv_listing_review_submit_flash([
        'status' => $status,
        'message' => 'Unable to submit your review right now.',
        'old' => [
            'rating' => (string) $ratingInput,
            'title' => (string) ($validation['title'] ?? ''),
            'comment' => (string) ($validation['comment'] ?? ''),
        ],
        'errors' => [
            'submit' => $e->getMessage(),
        ],
    ]);

    bv_listing_review_submit_redirect(bv_listing_review_redirect_url($returnUrl, ['review' => $status]));
}