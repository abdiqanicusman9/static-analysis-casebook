<?php session_start(); ?>
<!doctype html>
<title>Inventory login</title>
<script src="https://code.jquery.com/jquery-3.7.1.min.js"></script>
<form id="login-form" class="login-form">
  <input name="email"> <input name="password" type="password"> <button>Log in</button>
</form>
<script>
$('#login-form').submit(function (e) {
    e.preventDefault();
    $.post('ajax.php?action=login', $(this).serialize()).always(function (r, how) {
        var resp = how === 'success' ? r : r.responseText;
        if (resp == 1) { location.href = 'index.php'; return; }
        $('#login-form').prepend('<div class="alert alert-danger">' + resp + '</div>');   // original
    });
});
</script>
