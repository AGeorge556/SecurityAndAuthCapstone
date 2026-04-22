-- database.sql
CREATE TABLE Users (
    UserID INT PRIMARY KEY AUTO_INCREMENT,
    Username VARCHAR(100) NOT NULL,
    Email VARCHAR(100) NOT NULL,
    PasswordHash VARCHAR(255) NOT NULL,
    Role VARCHAR(50) DEFAULT 'user',
    CreatedAt DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- Index to speed up lookups and enforce uniqueness
CREATE UNIQUE INDEX idx_users_username ON Users(Username);
CREATE UNIQUE INDEX idx_users_email ON Users(Email);
