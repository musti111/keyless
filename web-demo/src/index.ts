import express from 'express';

const app =
  express();

const PORT =
  4000;

app.use(
  express.json()
);

// ==================================================
// HEALTH
// ==================================================

app.get(
  '/health',
  (_req, res) => {
    res.json({
      status: 'ok',
      service:
        'Keyless Web Demo',
      origin:
        `http://localhost:${PORT}`,
    });
  }
);

// ==================================================
// DEMO WEBSITE
// ==================================================

app.get(
  '/',
  (_req, res) => {
    res.type('html');

    res.send(`
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />

  <meta
    name="viewport"
    content="width=device-width, initial-scale=1.0"
  />

  <title>Keyless Web Demo</title>

  <style>
    * {
      box-sizing: border-box;
    }

    body {
      margin: 0;

      min-height: 100vh;

      display: flex;
      align-items: center;
      justify-content: center;

      font-family:
        Inter,
        system-ui,
        -apple-system,
        BlinkMacSystemFont,
        "Segoe UI",
        sans-serif;

      background:
        #f5f5f7;

      color:
        #151515;
    }

    .card {
      width: 100%;
      max-width: 420px;

      padding: 40px;

      background:
        white;

      border-radius:
        24px;

      box-shadow:
        0 18px 60px
        rgba(0, 0, 0, 0.08);

      text-align:
        center;
    }

    .logo {
      width: 64px;
      height: 64px;

      margin:
        0 auto 22px;

      display: flex;
      align-items: center;
      justify-content: center;

      border-radius:
        18px;

      background:
        #111111;

      color:
        white;

      font-size:
        28px;

      font-weight:
        700;
    }

    h1 {
      margin:
        0 0 10px;

      font-size:
        30px;
    }

    .subtitle {
      margin:
        0 0 32px;

      line-height:
        1.6;

      color:
        #666666;
    }

    button {
      width:
        100%;

      border:
        0;

      border-radius:
        14px;

      padding:
        15px 18px;

      font-size:
        16px;

      font-weight:
        600;

      cursor:
        pointer;

      background:
        #111111;

      color:
        white;
    }

    button:hover {
      opacity:
        0.88;
    }

    .origin {
      margin-top:
        24px;

      padding:
        12px;

      border-radius:
        12px;

      background:
        #f3f3f5;

      color:
        #666666;

      font-family:
        monospace;

      font-size:
        13px;
    }

    .status {
      margin-top:
        20px;

      min-height:
        24px;

      color:
        #555555;

      font-size:
        14px;
    }
  </style>
</head>

<body>
  <main class="card">

    <div class="logo">
      K
    </div>

    <h1>
      Web Demo
    </h1>

    <p class="subtitle">
      Sign in without entering a password.
      Your phone will confirm your identity
      through Keyless.
    </p>

    <button id="keylessButton">
      Sign in with Keyless
    </button>

    <div
      id="status"
      class="status"
    >
    </div>

    <div class="origin">
      Origin:
      http://localhost:${PORT}
    </div>

  </main>

  <script>
    const button =
      document.getElementById(
        'keylessButton'
      );

    const status =
      document.getElementById(
        'status'
      );

    button.addEventListener(
      'click',
      () => {
        status.textContent =
          'Keyless connection coming next...';
      }
    );
  </script>
</body>
</html>
    `);
  }
);

// ==================================================
// START
// ==================================================

app.listen(
  PORT,
  () => {
    console.log('');
    console.log(
      'Keyless Web Demo running'
    );

    console.log(
      `http://localhost:${PORT}`
    );

    console.log('');

    console.log(
      `Registered development origin will be: http://localhost:${PORT}`
    );

    console.log('');
  }
);