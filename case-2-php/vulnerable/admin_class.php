<?php
// The lines marked "original" are from the reviewed system. The rest is a small rebuild around them.
ini_set('display_errors', 1);                                                         // original
Class Action {
    private $db;

    public function __construct() {
        include 'db_connect.php';
        $this->db = $conn;
    }

    function login(){                                                                 // original
        extract($_POST);
        $qry = $this->db->query("SELECT *,concat(fullname) as name FROM users where email = '".$email."' and password = '".md5($password)."' ");
        if($qry->num_rows > 0){
            foreach ($qry->fetch_array() as $key => $value) {
                if($key != 'password' && !is_numeric($key))
                    $_SESSION['login_'.$key] = $value;
            }
            return 1;
        }else{
            return 3;
        }
    }

    function save_user(){
        extract($_POST);
        $data = "";
        foreach($_POST as $k => $v){
            if($k != 'id')
                $data .= ($data ? ", " : "") . "$k='$v'";
        }
        if (empty($id)) {                                                             // original
            $save = $this->db->query("INSERT INTO users SET $data");
        } else {
            $save = $this->db->query("UPDATE users SET $data WHERE id = $id");
        }
        if ($save) {
            return 1;
        }
    }

    function delete_user(){                                                           // original
        extract($_POST);
        $delete = $this->db->query("DELETE FROM users where id = ".$id);
        if($delete)
            return 1;
    }
}
