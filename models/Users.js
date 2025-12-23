import bcrypt from "bcrypt";

export let users = [
  {
    id: 1,
    username: "admin",
    email: "admin@example.com",
    password: bcrypt.hashSync("123456", 10),
    role: "admin",
  },
  {
    id: 2,
    username: "user1",
    email: "user1@example.com",
    password: bcrypt.hashSync("123456", 10),
    role: "user",
  },
];
