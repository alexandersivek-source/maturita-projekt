const mysql = require('mysql2');

// Database connection pool
const pool = mysql.createPool({
    host: 'localhost',
    user: 'root',
    password: '12345',
    database: 'spsdb',
    waitForConnections: true,
    connectionLimit: 10,
    queueLimit: 0
});

async function runMigration() {
    try {
        console.log('Starting database migration...');

        // Check if email column exists
        const [emailColumn] = await pool.promise().query(
            `SELECT * FROM INFORMATION_SCHEMA.COLUMNS 
             WHERE TABLE_NAME = 'users' AND COLUMN_NAME = 'email'`
        );

        if (emailColumn.length === 0) {
            console.log('Adding email column...');
            await pool.promise().query(
                `ALTER TABLE users ADD COLUMN email VARCHAR(255) DEFAULT NULL`
            );
            console.log('✓ Email column added');
        } else {
            console.log('✓ Email column already exists');
        }

        // Check if role column exists
        const [roleColumn] = await pool.promise().query(
            `SELECT * FROM INFORMATION_SCHEMA.COLUMNS 
             WHERE TABLE_NAME = 'users' AND COLUMN_NAME = 'role'`
        );

        if (roleColumn.length === 0) {
            console.log('Adding role column...');
            await pool.promise().query(
                `ALTER TABLE users ADD COLUMN role VARCHAR(50) DEFAULT 'user'`
            );
            console.log('✓ Role column added');
        } else {
            console.log('✓ Role column already exists');
        }

        // Check if status column exists
        const [statusColumn] = await pool.promise().query(
            `SELECT * FROM INFORMATION_SCHEMA.COLUMNS 
             WHERE TABLE_NAME = 'users' AND COLUMN_NAME = 'status'`
        );

        if (statusColumn.length === 0) {
            console.log('Adding status column...');
            await pool.promise().query(
                `ALTER TABLE users ADD COLUMN status VARCHAR(50) DEFAULT 'active'`
            );
            console.log('✓ Status column added');
        } else {
            console.log('✓ Status column already exists');
        }

        console.log('\n✓ Database migration completed successfully!');
        process.exit(0);

    } catch (error) {
        console.error('✗ Migration error:', error.message);
        process.exit(1);
    }
}

// Run migration
runMigration();
