# Case 2: the inventory login

I reviewed `admin_class.php`, `login.php` and `registration.php` of a PHP and MySQL inventory system. Then I rebuilt the weak lines as a small app and attacked it, so that every finding is shown and not only claimed. All results are from PHP 8.3 with MySQL ([results.json](results.json)).

| | Finding | Severity | Repair |
|---|---|---|---|
| 1 | Anybody can log in as admin, then change or delete every account (CWE-89) | Critical | prepared statements |
| 2 | Any user can become admin (CWE-915, CWE-862) | High | accept named fields only, check the role |
| 3 | Another website can act as the admin (CWE-352) | High | a token, checked on every request |
| 4 | Passwords are stored as MD5 (CWE-916) | Medium | `password_hash()`, old ones replaced at login |
| 5 | The password 123 is accepted (CWE-521) | Medium | check on the server |
| 6 | Errors show SQL and file paths (CWE-209) | Medium | write them to the log only |
| 7 | The session number survives the login (CWE-384) | Medium | new number at login |
| 8 | Server messages go into the page as HTML (CWE-79) | Low for now | insert them as text |

The severity is my own rating, from the possible damage and what an attacker needs first. Number 1 has to be repaired before anything else, because it needs no account at all.

The lines marked `// original` in [vulnerable](vulnerable) come from the reviewed system. The rest is my own filling, for example how `$data` is put together in `save_user()`, because I no longer have the whole code.

## SQL injection (CWE-89)

```php
$qry = $this->db->query("SELECT *,concat(fullname) as name FROM users where email = '".$email."' and password = '".md5($password)."' ");
```

The email `nobody' OR 1=1 -- ` ends the text early and makes the condition always true. The answer is the first user in the table, the admin. In `delete_user()`, the id `2 OR 1=1` deletes everybody.

The repair is a prepared statement. The database gets the query and the values separately, so a value can't become part of the query.

## Too much from the form (CWE-915, CWE-862)

`extract($_POST)` turns every field of a request into a variable, and `save_user()` writes whatever fields arrive. A clerk who adds `role=admin` to the form becomes admin. The fixed version names the fields it accepts and checks who is asking. I missed this in my first review.

## Script in the page (CWE-79)

```js
$('#login-form').prepend('<div class="alert alert-danger">' + resp + '</div>');
```

At first I rated this as an open hole. The test in a real Chrome gives a more careful answer. My attempt to bring in a script through the login's own error message **failed**. But when the server's answer contains what the visitor typed, the script runs. So the line is a trap waiting for the next change on the server. `.text(resp)` closes it.

## Requests from other websites (CWE-352)

Nothing in a request proves that it comes from the app's own page, so another website can make the admin's browser delete an account. My first fix created a token and forgot to check it, which protects nobody. The fixed version compares it on every request.

## Errors that talk (CWE-209)

My first review blamed the message "Invalid email or password". That was wrong: it's a good message, and my "after" screenshot had the same one. The real leak was one line higher up: `ini_set('display_errors', 1)`. A single `'` as email shows the SQL error, the path of the file and the line number.

## Passwords (CWE-521, CWE-916)

Registration accepted `123`, because only the browser checked. The strength rule now runs on the server.

Reading both files side by side shows something else. Registration stores `password_hash()`, the login compares `md5()`. If both use the same table, as in my rebuild, nobody who registers can ever log in. And MD5 is so fast that common passwords are found at once. The fixed login uses `password_verify()` and replaces old MD5 passwords when their owner logs in.

## Same session before and after login (CWE-384)

The session number doesn't change at login. Whoever plants a number in somebody's browser beforehand is logged in with them. `session_regenerate_id(true)` ends that. I missed this one the first time too.

## Run it

With PHP 8 (tested with 8.3, mysqli needed), a MySQL database called `casebook`, Chrome and `pip install playwright`:

```
php -S 127.0.0.1:8001 -t vulnerable
php -S 127.0.0.1:8002 -t fixed
python attacks.py http://127.0.0.1:8001 http://127.0.0.1:8002
```

Set `DB_USER`, `DB_PASS` and `DB_NAME` if yours differ. The script resets the `users` table before every attack and refuses addresses that aren't on your own computer.

## What's missing

- The rebuild shows that these lines are exploitable, not that the original system was in every case. Its other files may have checks I never saw.
- The fixed version has no limit on login attempts, so somebody could still try passwords one after another.
- Three files are not a full review of the system.
