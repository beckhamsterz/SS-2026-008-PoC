# =============================================================================
# Lab A — SS-2026-008 unauthenticated DB read
#   silverstripe/framework        6.3.9   (vulnerable: unauth form-method dispatch)
#   silverstripe/template-engine  1.0.2   (vulnerable: ftp:// template load;
#                                           NOTE: <%t %> injection already patched)
#   PHP 8.3, live (production) mode
#
# Impact on this build: unauthenticated arbitrary DataObject read via $List()
# (credential hashes, tokens, config, content). RCE is NOT reachable here because
# template-engine 1.0.2 fixed the <%t %> injection — see Lab B for the RCE chain.
# =============================================================================
FROM php:8.3-apache

RUN apt-get update && apt-get install -y git unzip libicu-dev libpng-dev libjpeg-dev libzip-dev \
 && docker-php-ext-configure gd --with-jpeg \
 && docker-php-ext-install intl gd pdo_mysql mysqli zip \
 && a2enmod rewrite \
 && rm -rf /var/lib/apt/lists/*

COPY --from=composer:2 /usr/bin/composer /usr/bin/composer

ENV APACHE_DOCUMENT_ROOT=/var/www/html/public \
    COMPOSER_ALLOW_SUPERUSER=1
RUN sed -ri 's!/var/www/html!${APACHE_DOCUMENT_ROOT}!g' /etc/apache2/sites-available/*.conf

# Last versions BELOW the SS-2026-008 patch (framework 6.3.10 / template-engine 1.0.3)
ARG FRAMEWORK_VERSION=6.3.9
ARG TEMPLATE_ENGINE_VERSION=1.0.2
WORKDIR /var/www/html
RUN composer create-project silverstripe/installer . ^6 --no-interaction \
 && composer config policy.advisories.block false \
 && composer require silverstripe/framework:${FRAMEWORK_VERSION} silverstripe/template-engine:${TEMPLATE_ENGINE_VERSION} -W --no-interaction \
 && chown -R www-data:www-data .

COPY seed.php /usr/local/bin/seed.php
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
