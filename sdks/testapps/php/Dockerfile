# The same shop in plain PHP and Laravel, on Apache.
FROM php:8.4-apache AS base
RUN apt-get update -qq && apt-get install -y -qq libpq-dev unzip >/dev/null && docker-php-ext-install pdo_pgsql opcache >/dev/null
RUN a2enmod rewrite >/dev/null && sed -i 's/^Listen 80$/Listen 8000/' /etc/apache2/ports.conf \
 && printf '<VirtualHost *:8000>\nDocumentRoot /app/public\n<Directory /app/public>\nRequire all granted\nFallbackResource /index.php\n</Directory>\n</VirtualHost>\n' > /etc/apache2/sites-available/000-default.conf
COPY php /opt/kestiro-php
RUN printf 'auto_prepend_file=/opt/kestiro-php/register.php\ndisplay_errors=0\nlog_errors=1\nerror_log=/dev/stderr\n' > /usr/local/etc/php/conf.d/kestiro.ini
# Apache's workers keep the settings in a folder they can write.
RUN mkdir -p /var/lib/kestiro && chown www-data /var/lib/kestiro
ENV KESTIRO_APP_CACHE=/var/lib/kestiro/settings.json

FROM base AS plain
COPY testapps/php/plain /app/public

FROM base AS laravel
COPY --from=composer:2 /usr/bin/composer /usr/bin/composer
RUN rm -rf /app && KESTIRO_APP_PROTECT=off COMPOSER_ALLOW_SUPERUSER=1 composer create-project --quiet --no-dev laravel/laravel /app
COPY testapps/php/laravel/web.php /app/routes/web.php
RUN cd /app && sed -i 's/^DB_CONNECTION=.*/DB_CONNECTION=pgsql/; s/^SESSION_DRIVER=.*/SESSION_DRIVER=cookie/; s/^CACHE_STORE=.*/CACHE_STORE=file/; s/^APP_DEBUG=.*/APP_DEBUG=false/; s/^APP_ENV=.*/APP_ENV=production/' .env \
 && printf '\nDB_URL=${DATABASE_URL}\n' >> .env && chown -R www-data storage bootstrap/cache
