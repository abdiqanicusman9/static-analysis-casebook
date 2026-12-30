-- Made-up people for the test. The passwords are stored the way the app did it: plain MD5.
DROP TABLE IF EXISTS users;
CREATE TABLE users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    fullname VARCHAR(200) NOT NULL,
    email VARCHAR(200) NOT NULL UNIQUE,
    contact VARCHAR(50) NOT NULL DEFAULT '',
    password VARCHAR(255) NOT NULL,
    role VARCHAR(20) NOT NULL DEFAULT 'staff'
);
INSERT INTO users (fullname, email, contact, password, role) VALUES
    ('Test Admin', 'admin@example.test', '100', MD5('Correct-Horse-9'), 'admin'),
    ('Test Clerk', 'clerk@example.test', '101', MD5('Warehouse-Door-4'), 'staff'),
    ('Test Buyer', 'buyer@example.test', '102', MD5('Purple-Ladder-7'), 'staff');
