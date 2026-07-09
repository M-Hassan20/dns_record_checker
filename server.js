const { app } = require('./netlify/functions/api');
const express = require('express');
const path = require('path');

const PORT = process.env.PORT || 3000;

// Mount static middleware for local serving
app.use(express.static(path.join(__dirname, 'public')));

app.listen(PORT, () => {
    console.log(`Server is running locally at http://localhost:${PORT}`);
});
