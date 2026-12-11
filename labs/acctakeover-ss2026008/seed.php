<?php
// Seeds one demo Member so the unauthenticated $List() DB-read PoC returns a
// credential hash on a fresh database. LAB USE ONLY.
$h  = getenv('SS_DATABASE_SERVER')   ?: 'db';
$db = getenv('SS_DATABASE_NAME')     ?: 'silverstripe';
$u  = getenv('SS_DATABASE_USERNAME');
$p  = getenv('SS_DATABASE_PASSWORD');

try {
    $pdo = new PDO("mysql:host=$h;dbname=$db", $u, $p, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
} catch (Throwable $e) {
    fwrite(STDERR, "[seed] db connect failed: " . $e->getMessage() . "\n");
    exit(0);
}

$email = 'admin@lab.local';
$c = $pdo->prepare("SELECT COUNT(*) FROM Member WHERE Email = ?");
$c->execute([$email]);
if ($c->fetchColumn()) {
    echo "[seed] member already present\n";
    exit(0);
}

// A real SilverStripe-compatible blowfish/bcrypt hash; only needs to exist in the
// table for the DB-read PoC to exfiltrate it.
$hash = password_hash('Str0ngPassw0rdd1234%#@$', PASSWORD_BCRYPT, ['cost' => 10]);
// SilverStripe's blowfish encryptor authenticates by recomputing
// crypt($password, '$2y$' . Salt) and comparing it to the stored Password, so the
// Member needs BOTH columns populated: Password = the full "$2y$10$..." hash, and
// Salt = that hash with the leading "$2y$" stripped ("10$" + the 22-char bcrypt
// salt). Without the Salt column the row exists but can never authenticate, so the
// account shows up as invalid at the login form.
$salt = substr($hash, 4, 25);
$pdo->prepare(
    "INSERT INTO Member (ClassName, Created, LastEdited, FirstName, Surname, Email, Password, Salt, PasswordEncryption, Locale)
     VALUES (?, NOW(), NOW(), 'Lab', 'Admin', ?, ?, ?, 'blowfish', 'en_US')"
)->execute(['SilverStripe\\Security\\Member', $email, $hash, $salt]);

echo "[seed] demo member created: $email\n";
