const express = require('express')
const mysql = require('mysql2');
const cookieParser = require('cookie-parser');
const utils = require('./utils');
const PDFDocument = require('pdfkit');
const bwipjs = require('bwip-js');
const path = require('path');
const app = express();

const pool = mysql.createPool({
    host: 'localhost',
    user: 'root',
    password: '12345',
    database: 'spsdb',
    waitForConnections: true,
    connectionLimit: 10,
    queueLimit: 0
});

app.use(cookieParser());

// authMiddleware - Overuje autentifikáciu užívateľa na základe auth cookies
const authMiddleware = async (req, res, next) => {
    const authCookie = req.cookies.auth;
    if (authCookie) {
        const [username, password] = authCookie.split('|');
        let match = await utils.verify(pool, username, password);
        if (match) {
            next();
        } else {
            if (req.path.startsWith('/change-password') || req.path.startsWith('/packages') || req.path.startsWith('/user') || req.path.startsWith('/vytvorit-objednavku') || req.path.startsWith('/generate-regc') || req.path.startsWith('/fill-user') || req.path.startsWith('/update-user') || req.path.startsWith('/update-user-password')) {
                res.status(401).json({ status: 0, error: "Chyba autorizácie" });
            } else {
                res.send('<script>window.location.href="/";</script>');
            }
        }
    } else {
        if (req.path.startsWith('/change-password') || req.path.startsWith('/packages') || req.path.startsWith('/user') || req.path.startsWith('/vytvorit-objednavku') || req.path.startsWith('/generate-regc') || req.path.startsWith('/fill-user') || req.path.startsWith('/update-user') || req.path.startsWith('/update-user-password')) {
            res.status(401).json({ status: 0, error: "Chyba autorizácie" });
        } else {
            res.send('<script>window.location.href="/";</script>');
        }
    }
};

app.use(express.json())
app.use("", express.static('front'))

// /change-password - Zmení heslo užívateľa na serveri
app.post('/change-password', authMiddleware, async (req, res) => {
    const { newPassword } = req.body;

    if (!newPassword || newPassword.length < 6) {
        return res.status(400).json({ status: 0, error: "Heslo musí mať aspoň 6 znakov" });
    }

    const authCookie = req.cookies.auth;
    const [username, password] = authCookie.split('|');
    
    try {
        const query = 'SELECT regc FROM users WHERE regc = ?';
        const [results] = await pool.promise().execute(query, [username]);

        if (results.length === 0) {
            return res.status(401).json({ status: 0, error: "Užívateľ nenájdený" });
        }

        const hashedPassword = await utils.hash(newPassword);
        const updateQuery = 'UPDATE users SET password = ? WHERE regc = ?';
        await pool.promise().execute(updateQuery, [hashedPassword, username]);

        res.json({ status: 1, message: "Heslo úspešne zmenené" });
    } catch (err) {
        console.error(err);
        res.status(500).json({ status: 0, error: "Chyba pri zmene hesla" });
    }
});

// /fill-user - Vracia údaje aktuálneho prihláseného užívateľa pre vyplnenie formulára
app.get('/fill-user', authMiddleware, (req, res) => {
    const authCookie = req.cookies.auth;
    const [username, password] = authCookie.split('|');

    pool.query('SELECT name, street, street_num, postal_code, cityname FROM users WHERE regc = ?', [username], (err, results) => {
        if (err) {
            return res.status(500).json({ error: err.message });
        }
        if (results.length === 0) {
            return res.status(404).json({ error: "Užívateľ nenájdený" });
        }
        res.json(results[0]);
    });
});

app.use("/dashboard", authMiddleware, express.static('dashboard'))

// /hash - Hašuje heslo používateľa pre bezpečnost
app.post('/hash', async (req, res) => {
    if (req.body.password) {
        const hashed = await utils.hash(req.body.password.toString());
        res.send(hashed);
    } else
        res.status("400").send("Invalid password.");
});

// /login - Overuje prihlásovacie údaje a vracia rolu užívateľa
app.post('/login', async (req, res) => {
    const username = req.body.user;
    const pass = req.body.pass;

    try {
        const query = 'SELECT regc, password, role, status FROM users WHERE regc = ?';
        const [results] = await pool.promise().execute(query, [username]);

        if (results.length === 0) {
            return res.status(401).json({ status: 0 });
        }

        const user = results[0];
        const match = await utils.compare(pass, user.password);

        if (!match) return res.status(401).json({ status: 0 });

        // Overenie či je účet aktívny (case-insensitive, null-safe)
        const statusValue = (user.status || '').toString().trim().toLowerCase();
        if (statusValue !== 'active') {
            return res.status(401).json({ status: 0, error: 'inactive' });
        }

        res.status(200).json({ status: 1, role: user.role });
    } catch (err) {
        console.error(err);
        res.status(500).json({ status: 0 });
    }
});

// /register - Registruje nového užívateľa v systéme
app.post('/register', async (req, res) => {
    try {
        const { regc, password, customername, customerstreet, customerstreetnum, customercitynum, customercityname, iban } = req.body;

        if (!regc || !password || !customername || !customerstreet || !customerstreetnum || !customercitynum || !customercityname || !iban) {
            return res.status(400).json({ error: "Missing values" });
        }

        const hashed = await utils.hash(password);

        await pool.promise().execute(
            `INSERT INTO users 
            (regc, password, name, street, street_num, postal_code, cityname, IBAN) 
            VALUES (?,?,?,?,?,?,?,?)`,
            [regc, hashed, customername, customerstreet, customerstreetnum, customercitynum, customercityname, iban]
        );

        res.json({ status: 1});

    } catch (err) {
        console.error(err);
        res.status(500).json({ status: 0, error: "DB error" });
    }
});


// /generate-regc - Generuje unikátne registračné číslo pre nového užívateľa
app.get('/generate-regc', async (req, res) => {
    try {
        const regc = await utils.generateRegc(pool);
        res.json({ regc });
    } catch (err) {
        console.error(err);
        res.status(500).json({ error: "Chyba pri generovaní regc" });
    }
});


// RandomID - Generuje náhodný retāzec znakov s vôĻou dĺžky (predvolene 18 znakov)
function RandomID(length = 18) {
    const chars = 'abcdefghijklmnopqrstuvwxyz0123456789';
    let result = '';

    for (let i = 0; i < length; i++) {
        const randomIndex = Math.floor(Math.random() * chars.length);
        result += chars[randomIndex];
    }

    return result;
}

// /packages - Vracia zoznam všetkých zásielok prihláseného užívateľa
app.get('/packages', (req, res) => {
    const authCookie = req.cookies.auth;
    let userid = "";
    if (authCookie) {
        const [username, password] = authCookie.split('|');
        userid = username;
        let match = utils.verify(pool, username, password);
        if (!match) {
            res.status(401).send('chyba autorizacie');
            return
        }
    } else {
        res.status(401).send('chyba autorizacie');
        return
    }

    pool.query('SELECT * FROM packages WHERE senderID = ?', [userid], (err, results) => {
        if (err) {
            return res.status(500).json({ error: err.message });
        }
        res.json(results);
    });
});

// /user - Vracia zoznam všetkých registrovaných užívateľov
app.get('/user', (req, res) => {
    const authCookie = req.cookies.auth;
    let userid = "";
    if (authCookie) {
        const [username, password] = authCookie.split('|');
        userid = username;
        let match = utils.verify(pool, username, password);
        if (!match) {
            res.status(401).send('chyba autorizacie');
            return
        }
    } else {
        res.status(401).send('chyba autorizacie');
        return
    }

    pool.query('SELECT regc, name, street, street_num, postal_code, cityname, IBAN, role, status FROM users', (err, results) => {
        if (err) {
            return res.status(500).json({ error: err.message });
        }
        res.json(results);
    });
});

// /vytvorit-objednavku - Vytvorí novú zásielku a uloží ju do databázy
app.post('/vytvorit-objednavku', (req, res) => {
    const authCookie = req.cookies.auth;
    let userid = "";
    if (authCookie) {
        const [username, password] = authCookie.split('|');
        userid = username;
        let match = utils.verify(pool, username, password);
        if (!match) {
            res.status(401).send('chyba autorizacie');
            return
        }
    } else {
        res.status(401).send('chyba autorizacie');
        return
    }

    const { sender, receiver, description } = req.body;

    const year = new Date().getFullYear();
    const cislo = `${year}-${RandomID()}`;

    const packageData = {
        packageNum: cislo,
        senderName: sender.name,
        senderID: parseInt(userid),
        senderContact: sender.person,
        senderMpn: sender.tel,
        senderAddress: sender.street,
        senderAddNum: sender.streetnum,
        senderPost: sender.citynum,
        senderCity: sender.cityname,
        recievernName: receiver.name,
        recieverContact: receiver.person,
        recieverMpn: receiver.tel,
        recieverAddress: receiver.street,
        recieverAddNum: receiver.streetnum,
        recieverPost: receiver.citynum,
        recieverCity: receiver.cityname,
        DATE: new Date(),
        goodsDescription: description.productDescription,
        numberOfPackages: parseInt(description.pieces, 10),
        WEIGHT: parseFloat(description.weight),
        COD: parseFloat(description.cash),
        Insurance: parseFloat(description.insurance)
    };

    const query = 'INSERT INTO packages SET ?';
    pool.query(query, packageData, (error, results) => {
        if (error) {
            console.error('chyba:', error);
            return res.status(500).json({ error: 'ERROR DATABAZE' });
        }
        res.status(201).json({ message: 'Package uspesne ulozeny', id: results.insertId });
    });
});

// /generate-pdf/:packageNum - Generuje PDF pre danú zásielku s čiarovým kódom
app.get('/generate-pdf/:packageNum', authMiddleware, async (req, res) => {
    const packageNum = req.params.packageNum;
    
    try {
        // Získanie údajov o balíku z databázy
        const [results] = await pool.promise().execute('SELECT * FROM packages WHERE packageNum = ?', [packageNum]);
        
        if (results.length === 0) {
            return res.status(404).json({ error: 'Zásielka nenájdená' });
        }
        
        const packageData = results[0];
        
        // Vytvorenie PDF dokumentu
        const doc = new PDFDocument({ size: 'A4', margin: 50 });
        
        // Nastavenie hlavičiek pre stiahnutie PDF
        res.setHeader('Content-Type', 'application/pdf');
        res.setHeader('Content-Disposition', `attachment; filename="zasielka-${packageNum}.pdf"`);
        
        // Stream PDF do odpovede
        doc.pipe(res);
        
        // Registrácia fontu Roboto
        const fontPath = path.join(__dirname, 'fonts', 'Roboto-Regular.ttf');
        doc.registerFont('Roboto', fontPath);
        doc.font('Roboto');
        
        // Generovanie čiarového kódu Code128
        try {
            const barcodeBuffer = await bwipjs.toBuffer({
                bcid: 'code128',
                text: packageNum,
                scale: 3,
                height: 10,
                includetext: false,
                textxalign: 'center'
            });
            
            // Pridanie čiarového kódu na stred stránky
            doc.image(barcodeBuffer, (doc.page.width - 300) / 2, 40, { width: 300 });
        } catch (err) {
            console.error('Chyba pri generovaní čiarového kódu:', err);
        }
        
        // Číslo balíka pod čiarovým kódom - bližšie k čiarovému kódu
        doc.fontSize(12).text(packageNum.toUpperCase(), 0, 110, { align: 'center' });
        
        // Hlavné sekcie - Odosielateľ a Príjemca
        let yPosition = 160;
        
        // Ľavá strana - Odosielateľ
        doc.fontSize(11).text('Odosielateľ:', 50, yPosition, { underline: true, width: 495, align: 'justify' });
        yPosition += 25;
        
        doc.fontSize(10)
            .text(`Reg. č.: ${packageData.senderID}`, 50, yPosition);
        yPosition += 20;
        
        doc.text(`Firma: ${packageData.senderName}`, 50, yPosition);
        yPosition += 20;
        
        doc.text(`Kontaktná osoba: ${packageData.senderContact}`, 50, yPosition);
        yPosition += 20;
        
        doc.text(`Tel. č.: ${packageData.senderMpn}`, 50, yPosition);
        yPosition += 20;
        
        doc.text(`Adresa: ${packageData.senderAddress} ${packageData.senderAddNum}`, 50, yPosition);
        yPosition += 20;
        
        doc.text(`Mesto: ${packageData.senderCity} - ${packageData.senderPost}`, 50, yPosition);
        yPosition += 20;
        
        doc.text(`PSČ: ${packageData.senderPost}`, 50, yPosition);
        
        // Pravá strana - Príjemca
        yPosition = 160;
        
        doc.fontSize(11).text('Príjemca:', 320, yPosition, { underline: true, width: 225, align: 'justify' });
        yPosition += 25;
        
        doc.fontSize(10)
            .text(`Firma: ${packageData.recievernName}`, 320, yPosition);
        yPosition += 20;
        
        doc.text(`Kontaktná osoba: ${packageData.recieverContact}`, 320, yPosition);
        yPosition += 20;
        
        doc.text(`Tel. č.: ${packageData.recieverMpn}`, 320, yPosition);
        yPosition += 20;
        
        doc.text(`Adresa: ${packageData.recieverAddress} ${packageData.recieverAddNum}`, 320, yPosition);
        yPosition += 20;
        
        doc.text(`Mesto: ${packageData.recieverCity}`, 320, yPosition);
        yPosition += 20;
        
        doc.text(`PSČ: ${packageData.recieverPost}`, 320, yPosition);
        
        // Sekcia zásielky
        yPosition = 340;
        
        doc.fontSize(11).text('Zásielka:', 50, yPosition, { underline: true, width: 495, align: 'justify' });
        yPosition += 25;
        
        const dateFormatted = new Date(packageData.DATE).toLocaleString('sk-SK');
        
        doc.fontSize(10)
            .text(`Dátum: ${dateFormatted}`, 50, yPosition);
        yPosition += 20;
        
        doc.text(`Popis tovaru: ${packageData.goodsDescription || '- nezaradené -'}`, 50, yPosition);
        yPosition += 20;
        
        doc.text(`Počet kusov: ${packageData.numberOfPackages} ks`, 50, yPosition);
        yPosition += 20;
        
        doc.text(`Váha: ${packageData.WEIGHT} kg`, 50, yPosition);
        yPosition += 20;
        
        doc.text(`Dobierka: ${packageData.COD} €`, 50, yPosition);
        yPosition += 20;
        
        doc.text(`Poistenie: ${packageData.Insurance} €`, 50, yPosition);
        
        // Finalizácia PDF
        doc.end();
        
    } catch (err) {
        console.error('Chyba pri generovaní PDF:', err);
        res.status(500).json({ error: 'Chyba pri generovaní PDF' });
    }
});

// /update-user - Aktualizuje údaje existujúceho užívateľa
app.post('/update-user', authMiddleware, async (req, res) => {
    try {
        const { regc, name, street, street_num, postal_code, cityname, IBAN, role, status } = req.body;

        // Validácia potrebných polí
        if (!regc || !name || !street || !street_num || !postal_code || !cityname || !IBAN) {
            return res.status(400).json({ status: 0, error: "Chýbajú potrebné polia" });
        }

        // Overenie existencie užívateľa
        const [userCheck] = await pool.promise().execute('SELECT regc FROM users WHERE regc = ?', [regc]);
        if (userCheck.length === 0) {
            return res.status(404).json({ status: 0, error: "Užívateľ nenájdený" });
        }

        // Aktualizácia údajov
        const updateQuery = `
            UPDATE users 
            SET name = ?, street = ?, street_num = ?, postal_code = ?, cityname = ?, IBAN = ?, role = ?, status = ?
            WHERE regc = ?
        `;

        await pool.promise().execute(updateQuery, [
            name,
            street,
            street_num,
            postal_code,
            cityname,
            IBAN,
            role || 'user',
            status || 'active',
            regc
        ]);

        res.json({ status: 1, message: "Údaje úspešne aktualizované" });

    } catch (err) {
        console.error('Chyba pri aktualizácii užívateľa:', err);
        res.status(500).json({ status: 0, error: "Chyba pri aktualizácii údajov" });
    }
});

// /update-user-password - Resetuje heslo užívateľa na pôvodné
app.post('/update-user-password', authMiddleware, async (req, res) => {
    try {
        const { regc, newPassword } = req.body;

        // Validácia potrebných polí
        if (!regc || !newPassword) {
            return res.status(400).json({ status: 0, error: "Chýbajú potrebné polia" });
        }

        if (newPassword.length < 6) {
            return res.status(400).json({ status: 0, error: "Heslo musí mať aspoň 6 znakov" });
        }

        // Overenie existencie užívateľa
        const [userCheck] = await pool.promise().execute('SELECT regc FROM users WHERE regc = ?', [regc]);
        if (userCheck.length === 0) {
            return res.status(404).json({ status: 0, error: "Užívateľ nenájdený" });
        }

        // Hashovanie a aktualizácia hesla
        const hashedPassword = await utils.hash(newPassword);
        const updateQuery = 'UPDATE users SET password = ? WHERE regc = ?';
        await pool.promise().execute(updateQuery, [hashedPassword, regc]);

        res.json({ status: 1, message: "Heslo úspešne resetované" });

    } catch (err) {
        console.error('Chyba pri resetovaní hesla:', err);
        res.status(500).json({ status: 0, error: "Chyba pri resetovaní hesla" });
    }
});

app.listen(80);