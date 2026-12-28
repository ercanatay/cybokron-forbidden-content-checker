# Pinned, so that every build uses the same reviewed base. Dependabot proposes its security updates as
# a new digest. By hand: docker buildx imagetools inspect php:8.3-apache
FROM php:8.3-apache@sha256:358bdcd2649e07dd0a5f77e0e2790d55665685c313c138e9d3e9cd8183e3ebdc

# curl, dom, mbstring and pdo_sqlite are part of the base image.
RUN apt-get update && apt-get install -y --no-install-recommends \
    libicu-dev \
    libzip-dev \
    && docker-php-ext-install intl zip \
    && a2enmod headers rewrite \
    && rm -rf /var/lib/apt/lists/*

# Without a php.ini PHP shows errors to visitors.
RUN mv "$PHP_INI_DIR/php.ini-production" "$PHP_INI_DIR/php.ini" \
    && printf 'expose_php = Off\n' > "$PHP_INI_DIR/conf.d/security.ini" \
    && printf 'ServerTokens Prod\nServerSignature Off\n' > /etc/apache2/conf-available/zz-security.conf \
    && a2enconf zz-security

ENV APACHE_DOCUMENT_ROOT=/var/www/html/public
RUN sed -ri -e 's!/var/www/html!${APACHE_DOCUMENT_ROOT}!g' /etc/apache2/sites-available/*.conf \
    && sed -ri -e 's!/var/www/!${APACHE_DOCUMENT_ROOT}!g' /etc/apache2/apache2.conf /etc/apache2/conf-available/*.conf

# Ports below 1024 can need root.
RUN sed -ri -e 's!^Listen 80$!Listen 8080!' /etc/apache2/ports.conf \
    && sed -ri -e 's!<VirtualHost \*:80>!<VirtualHost *:8080>!' /etc/apache2/sites-available/000-default.conf

WORKDIR /var/www/html
COPY . /var/www/html

# Only the storage belongs to the user of the server; the code stays read-only for it.
RUN mkdir -p /var/www/html/storage/logs /var/www/html/storage/reports \
    && chown -R www-data:www-data /var/www/html/storage \
    && chmod -R go= /var/www/html/storage

# www-data. A number, because Kubernetes cannot tell from a name that it is not root.
USER 33:33

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
    CMD php -r 'exit(@file_get_contents("http://127.0.0.1:8080/api/v1/healthz") === false ? 1 : 0);'

CMD ["apache2-foreground"]
