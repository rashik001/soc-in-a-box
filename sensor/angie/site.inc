# Содержимое сайта-приманки — общее для сервера «по IP» и сервера с доменом (conf.d/domain.conf)
root /srv/site;
index index.html;
limit_req zone=perip burst=40 nodelay;
add_header X-Powered-By "PHP/7.4.33" always;   # правдоподобия ради

error_page 404 /404.html;
location = /404.html { internal; }

# Формы входа: GET — страница, POST — во внутренний обработчик, который
# «отказывает во входе». Проксирование заставляет Angie прочитать тело
# запроса, и оно попадает в лог ($request_body) → SIEM видит логин/пароль.
location = /            { proxy_method GET; if ($request_method = POST) { proxy_pass http://127.0.0.1:8081; } try_files /index.html =404; }
location = /login       { proxy_method GET; if ($request_method = POST) { proxy_pass http://127.0.0.1:8081; } try_files /index.html =404; }
location = /wp-login.php { proxy_method GET; if ($request_method = POST) { proxy_pass http://127.0.0.1:8081; } default_type text/html; try_files /wp-login.html =404; }
location ~ ^/wp-admin    { return 302 /wp-login.php?redirect_to=$scheme://$host$request_uri&reauth=1; }
location ~ ^/admin(/|/login|/index\.php)?$ { proxy_method GET; if ($request_method = POST) { proxy_pass http://127.0.0.1:8081; } default_type text/html; try_files /admin/index.html =404; }
location ~ ^/(phpmyadmin|pma|phpMyAdmin)(/|/index\.php)?$ { proxy_method GET; if ($request_method = POST) { proxy_pass http://127.0.0.1:8081; } default_type text/html; try_files /phpmyadmin/index.html =404; }

# «Забытые» файлы — правдоподобные заглушки без настоящих секретов
location = /.env          { default_type text/plain; try_files /bait/env.txt =404; }
location = /.git/config   { default_type text/plain; try_files /bait/git-config.txt =404; }
location = /.git/HEAD     { default_type text/plain; return 200 "ref: refs/heads/main\n"; }
location = /backup.zip    { default_type application/zip; try_files /bait/backup.zip =404; }
location = /robots.txt    { default_type text/plain; try_files /robots.txt =404; }

location / { try_files $uri $uri/ =404; }
