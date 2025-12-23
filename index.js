import express from "express";
import bcrypt from "bcrypt";
import jwt from "jsonwebtoken";
import { users } from "./models/Users.js";

const app = express();
app.use(express.json());

const SECRET_KEY = "supersecretkey";
const TOKEN_EXPIRATION = "1h";

const authenticateJWT = (req, res, next) => {
  const authHeader = req.headers.authorization;
  if (!authHeader) return res.status(401).json({ error: "Токен отсутствует" });

  const token = authHeader.split(" ")[1];
  jwt.verify(token, SECRET_KEY, (err, user) => {
    if (err)
      return res.status(403).json({ error: "Неверный или просроченный токен" });
    req.user = user;
    next();
  });
};

const authorizeRole = (role) => (req, res, next) => {
  if (req.user.role !== role)
    return res.status(403).json({ error: "Доступ запрещён" });
  next();
};

app.post("/login", async (req, res) => {
  const { email, password } = req.body;
  const user = users.find((u) => u.email === email);
  if (!user) return res.status(404).json({ error: "Пользователь не найден" });

  const isMatch = await bcrypt.compare(password, user.password);
  if (!isMatch) return res.status(400).json({ error: "Неверный пароль" });

  const token = jwt.sign({ id: user.id, role: user.role }, SECRET_KEY, {
    expiresIn: TOKEN_EXPIRATION,
  });
  res.json({ token });
});

app.put("/update-email", authenticateJWT, (req, res) => {
  const { newEmail } = req.body;
  const user = users.find((u) => u.id === req.user.id);
  if (!user) return res.status(404).json({ error: "Пользователь не найден" });

  if (users.find((u) => u.email === newEmail))
    return res.status(400).json({ error: "Email уже занят" });

  user.email = newEmail;
  res.json({ message: "Email успешно обновлён", user });
});

app.delete("/delete-account", authenticateJWT, (req, res) => {
  const userIndex = users.findIndex((u) => u.id === req.user.id);
  if (userIndex === -1)
    return res.status(404).json({ error: "Пользователь не найден" });

  users.splice(userIndex, 1);
  res.json({ message: "Аккаунт успешно удалён" });
});

app.put("/update-role", authenticateJWT, authorizeRole("admin"), (req, res) => {
  const { id, role } = req.body;
  const user = users.find((u) => u.id === id);
  if (!user) return res.status(404).json({ error: "Пользователь не найден" });

  user.role = role;
  res.json({ message: "Роль успешно обновлена", user });
});

app.post("/refresh-token", authenticateJWT, (req, res) => {
  const user = users.find((u) => u.id === req.user.id);
  if (!user) return res.status(404).json({ error: "Пользователь не найден" });

  const token = jwt.sign({ id: user.id, role: user.role }, SECRET_KEY, {
    expiresIn: TOKEN_EXPIRATION,
  });
  res.json({ token });
});

const PORT = 3000;
app.listen(PORT, () => {
  console.log(`Сервер запущен на порту ${PORT}`);
});
