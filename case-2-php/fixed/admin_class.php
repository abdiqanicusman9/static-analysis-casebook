<?php
class Action {
    private mysqli $db;

    public function __construct() {
        include 'db_connect.php';
        $this->db = $conn;
    }

    function login(string $email, string $password): bool {
        $stmt = $this->db->prepare("SELECT id, fullname, email, role, password FROM users WHERE email = ?");
        $stmt->bind_param("s", $email);
        $stmt->execute();
        $user = $stmt->get_result()->fetch_assoc();

        // Every path does one slow hash, so the time it takes doesn't tell which addresses exist
        $stored = $user['password'] ?? '';
        $modern = str_starts_with($stored, '$');
        if ($modern) {
            $right = password_verify($password, $stored);
        } else {
            $new = password_hash($password, PASSWORD_DEFAULT);
            $right = $user && hash_equals($stored, md5($password));
        }
        if (!$right) return false;

        if (!$modern) {     // an old MD5 password is replaced at the first login
            $stmt = $this->db->prepare("UPDATE users SET password = ? WHERE id = ?");
            $stmt->bind_param("si", $new, $user['id']);
            $stmt->execute();
        }

        session_regenerate_id(true);
        foreach (['id', 'fullname', 'email', 'role'] as $key) $_SESSION['login_' . $key] = $user[$key];
        return true;
    }

    function save_user(int $id, string $fullname, string $email, string $contact): bool {
        $stmt = $this->db->prepare("UPDATE users SET fullname = ?, email = ?, contact = ? WHERE id = ?");
        $stmt->bind_param("sssi", $fullname, $email, $contact, $id);
        return $stmt->execute();
    }

    function delete_user(int $id): bool {
        $stmt = $this->db->prepare("DELETE FROM users WHERE id = ?");
        $stmt->bind_param("i", $id);
        return $stmt->execute();
    }

    function register(string $fullname, string $email, string $password): bool {
        $hash = password_hash($password, PASSWORD_DEFAULT);
        $stmt = $this->db->prepare("INSERT INTO users (fullname, email, password) VALUES (?, ?, ?)");
        $stmt->bind_param("sss", $fullname, $email, $hash);
        try {
            return $stmt->execute();
        } catch (mysqli_sql_exception $err) {
            if ($err->getCode() === 1062) return false;     // address already taken
            throw $err;
        }
    }
}
