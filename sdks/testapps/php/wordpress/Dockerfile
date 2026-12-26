# The same shop as a plugin of a new WordPress site. WATCH=plugin loads the
# library as a WordPress plugin only, as on hosting without access to php.ini.
FROM wordpress:php8.4-apache
RUN sed -i 's/^Listen 80$/Listen 8000/' /etc/apache2/ports.conf && sed -i 's/\*:80>/*:8000>/' /etc/apache2/sites-available/000-default.conf
COPY php /opt/kestiro-php
COPY testapps/php/wordpress/shop.php /usr/src/wordpress/wp-content/mu-plugins/shop.php
RUN printf 'display_errors=0\nlog_errors=1\nerror_log=/dev/stderr\n' > /usr/local/etc/php/conf.d/kestiro.ini \
 && printf 'RewriteEngine On\nRewriteCond %%{REQUEST_FILENAME} !-f\nRewriteCond %%{REQUEST_FILENAME} !-d\nRewriteRule . /index.php [L]\n' > /usr/src/wordpress/.htaccess \
 && mkdir -p /var/lib/kestiro && chown www-data /var/lib/kestiro
ENV KESTIRO_APP_CACHE=/var/lib/kestiro/settings.json
CMD ["sh", "-c", "if [ \"$WATCH\" = plugin ]; then cp /opt/kestiro-php/wordpress/kestiro-protect.php /usr/src/wordpress/wp-content/mu-plugins/; cp -r /opt/kestiro-php/src /usr/src/wordpress/wp-content/mu-plugins/src; else echo auto_prepend_file=/opt/kestiro-php/register.php >> /usr/local/etc/php/conf.d/kestiro.ini; fi; exec docker-entrypoint.sh apache2-foreground"]
