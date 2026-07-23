const express = require ("express");
const cors = require("cors");
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const swaggerUi = require('swagger-ui-express');
const swaggerJsdoc = require('swagger-jsdoc');
const app = express();
const port =7000;
const dotenv = require('dotenv');
dotenv.config();
const ACCESS_TOKEN_SECRET = "access_secret_key";
const REFRESH_TOKEN_SECRET = "refresh_secret_key";
const swaggerOptions = {
  definition: {
    openapi: '3.0.0',
    info: {
      title: 'New Backend API',
      version: '1.0.0',
      description: 'API documentation for the Express backend',
    },
    servers: [
      {
        url: 'http://localhost:7000',
      },
    ],
    components: {
      securitySchemes: {
        bearerAuth: {
          type: 'http',
          scheme: 'bearer',
          bearerFormat: 'JWT',
        }
      }
    },
    security: [{
      bearerAuth: []
    }]
  },
  apis: ['./index.js'],
};

const swaggerSpec = swaggerJsdoc(swaggerOptions);
app.use('/api-docs', swaggerUi.serve, swaggerUi.setup(swaggerSpec));

app.use(cors());
app.use(express.json());


const { MongoClient, ServerApiVersion,ObjectId } = require('mongodb');
const uri = process.env.MONGO_URL;

// Create a MongoClient with a MongoClientOptions object to set the Stable API version
const client = new MongoClient(uri, {
  serverApi: {
    version: ServerApiVersion.v1,
    strict: true,
    deprecationErrors: true,
  }
});

async function run() {
  try {
    // Connect the client to the server	(optional starting in v4.7)
    await client.connect();

    const practice=client.db("tdb").collection("products");

    
    const usersCollection = client.db("demo").collection("users");


    /**
     * @swagger
     * /register:
     *   post:
     *     summary: Register a new user
     *     tags: [Users]
     *     requestBody:
     *       required: true
     *       content:
     *         application/json:
     *           schema:
     *             type: object
     *             properties:
     *               username:
     *                 type: string
     *               password:
     *                 type: string
     *     responses:
     *       201:
     *         description: User registered successfully
     *       400:
     *         description: User already exists
     *       500:
     *         description: Error registering user
     */
     app.post('/register', async (req, res) => {
      try {
        const { username, password } = req.body;
        const existingUser = await usersCollection.findOne({ username });
        if (existingUser) {
          return res.status(400).json({ message: "User already exists" });
        }

        const hashedPassword = await bcrypt.hash(password, 10);
        await usersCollection.insertOne({ username, password: hashedPassword,  refreshToken: "" });

        res.status(201).json({ message: "User registered successfully" });
        console.log("User registered:", username);
      } catch (error) {
        res.status(500).json({ message: "Error registering user", error });
      }
    });




   /**
    * @swagger
    * /login:
    *   post:
    *     summary: Login user
    *     tags: [Users]
    *     requestBody:
    *       required: true
    *       content:
    *         application/json:
    *           schema:
    *             type: object
    *             properties:
    *               username:
    *                 type: string
    *               password:
    *                 type: string
    *     responses:
    *       200:
    *         description: Login successful
    *       401:
    *         description: Invalid credentials
    *       500:
    *         description: Error logging in
    */
   app.post('/login', async (req, res) => {
  try {
    const { username, password } = req.body;

    const user = await usersCollection.findOne({ username });

    if (!user) {
      return res.status(401).json({
        message: "User not found. Please register."
      });
    }

    const isValidPassword = await bcrypt.compare(password, user.password);

    if (!isValidPassword) {
      return res.status(401).json({
        message: "Invalid password"
      });
    }


    const accessToken = jwt.sign(
      { username },
      ACCESS_TOKEN_SECRET,
      { expiresIn: "15m" }
    );


    const refreshToken = jwt.sign(
      { username },
      REFRESH_TOKEN_SECRET,
      { expiresIn: "7d" }
    );


    await usersCollection.updateOne(
      { username },
      {
        $set: {
          refreshToken
        }
      }
    );

    res.json({
      accessToken,
      refreshToken
    });

    console.log("User logged in:", username);

  } catch (error) {

    res.status(500).json({
      message: "Error logging in",
      error
    });

  }
});

app.post('/refreshToken', async (req, res) => {

  const { refreshToken } = req.body;

  if (!refreshToken) {
    return res.status(401).json({
      message: "Refresh token required"
    });
  }
  try {
    const user = await usersCollection.findOne({
      refreshToken
    });
    if (!user) {
      return res.status(403).json({
        message: "Invalid refresh token"
      });
    }
    jwt.verify(refreshToken, REFRESH_TOKEN_SECRET, (err, decoded) => {

      if (err) {
        return res.status(403).json({
          message: "Refresh token expired"
        });
      }
      const newAccessToken = jwt.sign(
        {
          username: decoded.username
        },
        ACCESS_TOKEN_SECRET,
        {
          expiresIn: "15m"
        }
      );

      res.json({
        accessToken: newAccessToken
      });

    });

  } catch (error) {

    res.status(500).json({
      message: "Server Error",
      error
    });

  }

});

app.post('/logout', async (req, res) => {
  const { username } = req.body;
  await usersCollection.updateOne(
    { username },
    {
      $set: {
        refreshToken: ""
      }
    }
  );
  res.json({
    message: "Logged out successfully"
  });
});


   app.post('/verifyToken', (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];
  if (!token) {
    return res.status(401).json({
      valid: false,
      message: "No token provided"
    });
  }

  jwt.verify(token, ACCESS_TOKEN_SECRET, (err, decoded) => {

    if (err) {
      return res.status(401).json({
        valid: false,
        message: "Access token expired"
      });
    }

    res.json({
      valid: true,
      username: decoded.username
    });

  });

});


    const verifyToken = (req, res, next) => {
      const token = req.headers.authorization?.split(" ")[1];
      if (!token) {
        return res.status(401).json({ valid: false, message: "No token provided" });
      }

      jwt.verify(token, ACCESS_TOKEN_SECRET, (err, decoded) => {
        if (err) {
          return res.status(401).json({ valid: false, message: "Access token expired" });
        }
        req.user = decoded;
        next();
      });
    };

    /**
     * @swagger
     * /upload:
     *   post:
     *     summary: Create a new product
     *     tags: [Products]
     *     security:
     *       - bearerAuth: []
     *     requestBody:
     *       required: true
     *       content:
     *         application/json:
     *           schema:
     *             type: object
     *     responses:
     *       200:
     *         description: Product created successfully
     *       401:
     *         description: Unauthorized
     */
        app.post("/upload", verifyToken, async(req,res)=>{
        const data=req.body;
        console.log(data);
        const result=await practice.insertOne(data);
        res.send(result);
    });

    /**
     * @swagger
     * /getdata:
     *   get:
     *     summary: Get all products
     *     tags: [Products]
     *     security:
     *       - bearerAuth: []
     *     responses:
     *       200:
     *         description: Returns a list of products
     *       401:
     *         description: Unauthorized
     */
      app.get("/getdata",verifyToken, async(req,res)=>{
        const sdata=practice.find()
        const result=await sdata.toArray();
        res.send(result);
    });

    /**
     * @swagger
     * /getid/{id}:
     *   get:
     *     summary: Get a product by ID
     *     tags: [Products]
     *     security:
     *       - bearerAuth: []
     *     parameters:
     *       - in: path
     *         name: id
     *         required: true
     *         schema:
     *           type: string
     *         description: The product ID
     *     responses:
     *       200:
     *         description: Returns the product
     *       401:
     *         description: Unauthorized
     */
       app.get("/getid/:id",verifyToken,async(req,res)=>{
        const id=req.params.id;
        const obj={_id:new ObjectId(id)};
        const result=await practice.findOne(obj);
        res.send(result);
    })
    
    /**
     * @swagger
     * /delid/{id}:
     *   delete:
     *     summary: Delete a product by ID
     *     tags: [Products]
     *     security:
     *       - bearerAuth: []
     *     parameters:
     *       - in: path
     *         name: id
     *         required: true
     *         schema:
     *           type: string
     *         description: The product ID
     *     responses:
     *       200:
     *         description: Product deleted
     *       401:
     *         description: Unauthorized
     */
       app.delete("/delid/:id",verifyToken,async(req,res)=>{
        const id=req.params.id;
        const obj={_id:new ObjectId(id)};
        const result=await practice.deleteOne(obj);
        res.send(result);
    })

    /**
     * @swagger
     * /edit/{id}:
     *   patch:
     *     summary: Update a product by ID
     *     tags: [Products]
     *     security:
     *       - bearerAuth: []
     *     parameters:
     *       - in: path
     *         name: id
     *         required: true
     *         schema:
     *           type: string
     *         description: The product ID
     *     requestBody:
     *       required: true
     *       content:
     *         application/json:
     *           schema:
     *             type: object
     *     responses:
     *       200:
     *         description: Product updated
     *       401:
     *         description: Unauthorized
     */
    app.patch("/edit/:id", verifyToken, async(req,res)=>{
        const id=req.params.id;
        const obj={_id:new ObjectId(id)};
        const data=req.body;
        const changedata={$set:{...data}}
        const options={upsert:true};
        const result = await practice.updateOne(obj,changedata,options)
        res.send(result)
    })


    // Send a ping to confirm a successful connection
    await client.db("admin").command({ ping: 1 });
    console.log("Pinged your deployment. You successfully connected to MongoDB!");
  } finally {
    // Ensures that the client will close when you finish/error
    //await client.close();
  }
}
run().catch(console.dir);

app.listen(port,()=>{
    console.log("server is running on ", port)
});
