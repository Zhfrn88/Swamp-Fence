FROM wordpress:6.7-php8.2-apache

# Install MariaDB client (fast mysqldump/mysql reset), rsync, unzip, jq, composer
RUN apt-get update && apt-get install -y --no-install-recommends \
    default-mysql-client \
    less \
    jq \
    rsync \
    unzip \
    zip \
    git \
    && rm -rf /var/lib/apt/lists/*

# Disable strict self-signed TLS check on Debian Bookworm MariaDB client for internal Docker network
RUN mkdir -p /etc/mysql/mariadb.conf.d \
    && printf "[client]\nssl = 0\n" > /etc/mysql/mariadb.conf.d/99-sf-client.cnf

# Install official WP-CLI inside the WordPress container for zero-overhead exec
RUN curl -fsSL https://raw.githubusercontent.com/wp-cli/builds/gh-pages/phar/wp-cli.phar -o /usr/local/bin/wp \
    && chmod +x /usr/local/bin/wp

# Pre-install Composer + nikic/php-parser in /opt/sf-tools so Phase 2 AST slicing works natively
COPY --from=composer:2.8 /usr/bin/composer /usr/local/bin/composer
RUN mkdir -p /opt/sf-tools \
    && COMPOSER_ALLOW_SUPERUSER=1 composer --working-dir=/opt/sf-tools require nikic/php-parser:^5.3 --no-interaction --no-progress --prefer-dist \
    && COMPOSER_ALLOW_SUPERUSER=1 composer clear-cache

# Prepare snapshot storage owned by www-data for sub-second DB + filesystem restores
RUN mkdir -p /sf-snapshots/uploads_baseline /var/www/.wp-cli/cache \
    && chown -R www-data:www-data /sf-snapshots /var/www/.wp-cli
