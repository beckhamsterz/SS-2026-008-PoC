#!/bin/sh
# Lab entrypoint: wait for the database, build the SilverStripe schema, seed a
# demo Member, then start Apache. Lab use only.
set -e
cd /var/www/html

echo "[entrypoint] waiting for database to accept connections..."
until php -r '
  $h=getenv("SS_DATABASE_SERVER")?:"db";
  $u=getenv("SS_DATABASE_USERNAME"); $p=getenv("SS_DATABASE_PASSWORD");
  try { new PDO("mysql:host=$h", $u, $p); } catch (Throwable $e) { exit(1); }
'; do echo "[entrypoint]   db not ready, retrying in 2s..."; sleep 2; done

echo "[entrypoint] building database schema (dev/build)..."
vendor/bin/sake dev/build >/dev/null 2>&1 || vendor/bin/sake dev/build || true

echo "[entrypoint] seeding demo admin Member..."
php /usr/local/bin/seed.php || true

echo "[entrypoint] starting Apache..."
exec apache2-foreground
