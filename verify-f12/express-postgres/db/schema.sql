create table users (id serial primary key, email text not null, password_hash text not null);
create table orders (id serial primary key, user_id int references users(id), total int);
