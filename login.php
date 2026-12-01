<?php require_once __DIR__ . '/includes/auth.php';
require_once __DIR__ . '/includes/db_connect.php';
if (user()) go(user()['role'] === 'admin' ? 'admin/dashboard.php' : 'resident/dashboard.php');
$error = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    check_csrf();
    $identity = trim($_POST['identity'] ?? '');
    $pw = $_POST['password'] ?? '';
    $s = $pdo->prepare('SELECT id,first_name,last_name,username,email,password_hash,role,is_active FROM users WHERE username=? OR email=? LIMIT 1');
    $s->execute([$identity, $identity]);
    $u = $s->fetch();
    if ($u && (int)$u['is_active'] === 1 && password_verify($pw, $u['password_hash'])) {
        session_regenerate_id(true);
        $_SESSION['user'] = ['id' => (int)$u['id'], 'first_name' => $u['first_name'], 'last_name' => $u['last_name'], 'username' => $u['username'], 'email' => $u['email'], 'role' => $u['role']];
        $_SESSION['csrf'] = bin2hex(random_bytes(32));
        go($u['role'] === 'admin' ? 'admin/dashboard.php' : 'resident/dashboard.php');
    } else {
        $error = 'Invalid username/email or password, or the account is inactive.';
    }
}
page_start('Login'); ?><section class="form-wrap narrow">
    <div class="form-heading"><span class="eyebrow">WELCOME BACK</span>
        <h1>Login to SagipConnect</h1>
        <p>Access announcements, reports, and emergency information.</p>
    </div><?php if ($error): ?>
        <div class="alert error"><?= e($error) ?>
        </div><?php endif; ?><form method="post" class="card form-card">
        <input type="hidden" name="csrf_token" value="<?= e(csrf()) ?>">
        <label>Username or Email<input name="identity" required autocomplete="username" value="<?= e($_POST['identity'] ?? '') ?>"></label>
        <label>Password<input type="password" name="password" required autocomplete="current-password"></label>
        <button class="btn primary wide">Login</button>
        <p class="form-foot">New to SagipConnect? <a href="<?= url('signup.php') ?>">Create an account</a></p>
    </form>
</section><?php page_end(); ?>