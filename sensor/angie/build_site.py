#!/usr/bin/env python3
"""Генерирует статические страницы сайта-приманки (вымышленная компания «Талика Логистик»).

  python3 build_site.py      → sensor/angie/site/

Никаких настоящих секретов: все «пароли» и ключи — случайные строки, сгенерированные заново.
"""
import os
import secrets
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
SITE = os.path.join(HERE, "site")
CO = "ООО «Талика Логистик»"

PORTAL_CSS = """body{margin:0;font:15px/1.5 Arial,sans-serif;background:#eef1f5;color:#1f2a37}
header{background:#123a63;color:#fff;padding:14px 32px;display:flex;justify-content:space-between;align-items:center}
header b{font-size:18px}.wrap{max-width:420px;margin:60px auto;background:#fff;border-radius:6px;padding:28px 32px;box-shadow:0 2px 10px #0001}
input{width:100%;box-sizing:border-box;padding:9px 10px;margin:6px 0 14px;border:1px solid #c5ccd6;border-radius:4px}
button{background:#1e6bb8;color:#fff;border:0;padding:10px 18px;border-radius:4px;cursor:pointer;width:100%}
.err{background:#fdecec;color:#a32020;padding:8px 10px;border-radius:4px;margin-bottom:12px}
footer{text-align:center;color:#7a8696;font-size:12px;margin:30px}"""


def portal(error=False):
    err = '<div class="err">Неверное имя пользователя или пароль.</div>' if error else ""
    return f"""<!doctype html><html lang="ru"><head><meta charset="utf-8"><title>Корпоративный портал — {CO}</title>
<meta name="viewport" content="width=device-width,initial-scale=1"><style>{PORTAL_CSS}</style></head><body>
<header><b>ТАЛИКА · Корпоративный портал</b><span>Служба ИТ: доб. 1100</span></header>
<div class="wrap"><h2 style="margin-top:0">Вход для сотрудников</h2>{err}
<form method="post" action="/login"><label>Учётная запись (домен TALIKA)</label><input name="username" autocomplete="username">
<label>Пароль</label><input name="password" type="password" autocomplete="current-password"><button>Войти</button></form>
<p style="font-size:13px;color:#677">Забыли пароль? Обратитесь в службу ИТ.</p></div>
<footer>© 2014–2026 {CO}. Портал v3.8.2</footer></body></html>"""


def wp(error=False):
    err = ('<div id="login_error"><strong>Ошибка</strong>: введён неверный пароль для пользователя. '
           '<a href="/wp-login.php?action=lostpassword">Забыли пароль?</a></div>') if error else ""
    return f"""<!DOCTYPE html><html lang="ru-RU"><head><meta charset="UTF-8"><title>Войти &lsaquo; Новости ТАЛИКА &#8212; WordPress</title>
<meta name="robots" content="noindex, nofollow"><meta name="generator" content="WordPress 6.4.3">
<style>body{{background:#f0f0f1;font:13px -apple-system,Segoe UI,Roboto,sans-serif}}#login{{width:320px;margin:8% auto}}
form{{background:#fff;border:1px solid #c3c4c7;padding:26px 24px;box-shadow:0 1px 3px rgba(0,0,0,.04)}}
input[type=text],input[type=password]{{width:100%;font-size:24px;padding:3px 5px;margin:2px 0 16px;box-sizing:border-box}}
#login_error{{border-left:4px solid #d63638;background:#fff;padding:12px;margin-bottom:20px}}
.button-primary{{background:#2271b1;border:0;color:#fff;padding:0 12px;height:32px;border-radius:3px;float:right}}</style></head>
<body class="login"><div id="login"><h1 style="text-align:center">WordPress</h1>{err}
<form name="loginform" id="loginform" action="/wp-login.php" method="post">
<p><label for="user_login">Имя пользователя или email</label><input type="text" name="log" id="user_login"></p>
<p><label for="user_pass">Пароль</label><input type="password" name="pwd" id="user_pass"></p>
<p><label><input name="rememberme" type="checkbox" value="forever"> Запомнить меня</label>
<input type="submit" name="wp-submit" class="button-primary" value="Войти"><input type="hidden" name="testcookie" value="1"></p>
</form></div></body></html>"""


def admin(error=False):
    err = '<p style="color:#c33">Доступ запрещён: неверные учётные данные.</p>' if error else ""
    return f"""<!doctype html><html lang="ru"><head><meta charset="utf-8"><title>Панель администратора</title>
<style>{PORTAL_CSS}</style></head><body><header><b>ТАЛИКА · Администрирование</b><span>v3.8.2</span></header>
<div class="wrap"><h2 style="margin-top:0">Панель администратора</h2>{err}
<form method="post" action="/admin/login"><label>Логин</label><input name="login"><label>Пароль</label>
<input name="password" type="password"><button>Войти</button></form></div></body></html>"""


def pma(error=False):
    err = ('<div style="background:#fbe3e4;border:1px solid #c00;padding:6px;margin:8px 0">'
           'mysqli::real_connect(): (HY000/1045): Access denied for user</div>') if error else ""
    return f"""<!DOCTYPE HTML><html lang="ru" dir="ltr"><head><meta charset="utf-8"><title>phpMyAdmin</title>
<meta name="robots" content="noindex,nofollow"><style>body{{font:13px sans-serif;background:#fff}}
#login{{width:380px;margin:60px auto}}fieldset{{border:1px solid #aaa;padding:14px}}input{{margin:4px 0 10px;width:100%}}</style></head>
<body><div id="login"><h1>Добро пожаловать в phpMyAdmin</h1>{err}
<form method="post" action="/phpmyadmin/index.php"><fieldset><legend>Авторизация</legend>
<label>Пользователь:</label><input type="text" name="pma_username"><label>Пароль:</label><input type="password" name="pma_password">
<input type="hidden" name="server" value="1"><input type="submit" value="Вперёд"></fieldset></form>
<p style="color:#888">phpMyAdmin 5.2.1</p></div></body></html>"""


def env_txt():
    # Похоже на Laravel .env, но все значения — свежие случайные строки, нигде не используются
    return f"""APP_NAME=TalikaPortal
APP_ENV=production
APP_KEY=base64:{secrets.token_urlsafe(32)}
APP_DEBUG=false
APP_URL=https://portal.talika.local

DB_CONNECTION=mysql
DB_HOST=10.20.1.15
DB_PORT=3306
DB_DATABASE=portal_prod
DB_USERNAME=portal
DB_PASSWORD={secrets.token_urlsafe(12)}

MAIL_HOST=mail.talika.local
MAIL_USERNAME=noreply@talika.local
MAIL_PASSWORD={secrets.token_urlsafe(10)}

REDIS_HOST=10.20.1.16
REDIS_PASSWORD={secrets.token_hex(8)}
"""


GIT_CONFIG = """[core]
\trepositoryformatversion = 0
\tfilemode = true
\tbare = false
\tlogallrefupdates = true
[remote "origin"]
\turl = git@git.talika.local:it/portal.git
\tfetch = +refs/heads/*:refs/remotes/origin/*
[branch "main"]
\tremote = origin
\tmerge = refs/heads/main
"""


def backup_zip(path):
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("README.txt", "Резервная копия портала от 2025-11-03. Восстановление: см. wiki ИТ.\n")
        rows = "\n".join(
            f"INSERT INTO users VALUES ({i},'user{i}@talika.local','$2y$10${secrets.token_urlsafe(40)[:53]}');"
            for i in range(1, 6))
        z.writestr("portal_prod.sql", "-- MySQL dump 10.13\nCREATE TABLE users (id int, email varchar(128), pass varchar(64));\n"
                   + rows + "\n")


def write(rel, text):
    p = os.path.join(SITE, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8") as f:
        f.write(text)


def main():
    write("index.html", portal())
    write("wp-login.html", wp())
    write("admin/index.html", admin())
    write("phpmyadmin/index.html", pma())
    write("failed/portal.html", portal(True))
    write("failed/wp-login.html", wp(True))
    write("failed/admin.html", admin(True))
    write("failed/phpmyadmin.html", pma(True))
    write("404.html", "<!doctype html><title>404 Not Found</title><h1>Not Found</h1>"
                      "<p>The requested URL was not found on this server.</p>")
    write("robots.txt", "User-agent: *\nDisallow: /admin/\nDisallow: /backup.zip\nDisallow: /wp-admin/\n")
    write("bait/env.txt", env_txt())
    write("bait/git-config.txt", GIT_CONFIG)
    backup_zip(os.path.join(SITE, "bait", "backup.zip"))
    print("Сайт-приманка собран в", SITE)


if __name__ == "__main__":
    main()
