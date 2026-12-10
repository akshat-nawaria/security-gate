"""Express adapter: middleware order and path prefixes, routers across files, guard evidence, and the traps."""

from __future__ import annotations

from appmodel_helpers import auth, model_of, route

SESSION = """
function SessionHandler(db) {
    this.isLoggedInMiddleware = (req, res, next) => {
        if (req.session.userId) { return next(); }
        return res.redirect("/login");
    };
    this.isAdminMiddleware = (req, res, next) => {
        if (req.session.userId && req.user && req.user.isAdmin) { return next(); }
        return res.status(403).send("Forbidden");
    };
    this.handleLogin = (req, res, next) => {
        users.check(req.body, (err, user) => {
            if (err) return next(err);
            req.session.userId = user._id;
            return res.redirect("/dashboard");
        });
    };
}
module.exports = SessionHandler;
"""


def test_plain_route_and_inline_session_middleware() -> None:
    m = model_of({"server.js": """
        const express = require('express');
        const app = express();
        app.get('/open', (req, res) => res.send('hi'));
        app.get('/mine', (req, res, next) => {
            if (!req.session.user) return res.status(401).end();
            next();
        }, (req, res) => res.json({}));
    """})
    assert auth(m, "GET", "/open") == "none"
    r = route(m, "GET", "/mine")
    assert r.auth == "login" and r.framework == "express"


def test_middleware_order_matters() -> None:
    m = model_of({"server.js": """
        const express = require('express');
        const jwt = require('jsonwebtoken');
        const app = express();
        function auth(req, res, next) {
            try { req.user = jwt.verify(req.headers.authorization, 'k'); next(); }
            catch (e) { res.status(401).end(); }
        }
        app.get('/before', (req, res) => res.end());
        app.use(auth);
        app.get('/after', (req, res) => res.end());
    """})
    assert auth(m, "GET", "/before") == "none"
    r = route(m, "GET", "/after")
    assert r.auth == "login" and r.guards[0].verifies_token is True


def test_use_path_matches_whole_segments_only() -> None:
    m = model_of({"server.js": """
        const express = require('express');
        const app = express();
        const requireLogin = (req, res, next) => req.session.userId ? next() : res.redirect('/login');
        app.use('/api', requireLogin);
        app.get('/api', (req, res) => res.end());
        app.get('/api/orders/:id', (req, res) => res.end());
        app.get('/apix', (req, res) => res.end());
        app.get('/other', (req, res) => res.end());
    """})
    assert auth(m, "GET", "/api") == "login"
    assert auth(m, "GET", "/api/orders/:id") == "login"
    assert auth(m, "GET", "/apix") == "none"
    assert auth(m, "GET", "/other") == "none"


def test_param_segments_in_use_paths() -> None:
    m = model_of({"server.ts": """
        import express from 'express';
        import * as security from './insecurity';
        const app = express();
        app.use('/rest/basket/:id', security.isAuthorized());
        app.get('/rest/basket/:id', (req, res) => res.end());
        app.get('/rest/products', (req, res) => res.end());
    """, "insecurity.ts": """
        import expressJwt from 'express-jwt';
        export const isAuthorized = () => expressJwt(({ secret: 'pub' }) as any);
    """})
    assert auth(m, "GET", "/rest/basket/:id") == "login"
    assert auth(m, "GET", "/rest/products") == "none"


def test_router_in_another_file_with_router_level_guard() -> None:
    m = model_of({
        "routes/orders.js": """
            const express = require('express');
            const { requireAuth } = require('../auth');
            const router = express.Router();
            router.get('/public-count', (req, res) => res.end());
            router.use(requireAuth);
            router.get('/:id', (req, res) => res.end());
            router.delete('/:id', (req, res) => res.end());
            module.exports = router;
        """,
        "auth.js": """
            const jwt = require('jsonwebtoken');
            exports.requireAuth = (req, res, next) => {
                const token = (req.headers.authorization || '').replace('Bearer ', '');
                try { req.user = jwt.verify(token, process.env.SECRET); return next(); }
                catch { return res.sendStatus(401); }
            };
        """,
        "server.js": """
            const express = require('express');
            const app = express();
            app.use('/api/orders', require('./routes/orders'));
        """,
    })
    assert auth(m, "GET", "/api/orders/public-count") == "none"
    r = route(m, "DELETE", "/api/orders/:id")
    assert r.auth == "login" and r.guards[0].applied_at == "router"


def test_guard_on_the_mount_applies_to_the_whole_router() -> None:
    m = model_of({"server.js": """
        const express = require('express');
        const app = express();
        const admin = express.Router();
        const isAdmin = (req, res, next) => {
            if (req.session.userId && req.session.role === 'admin') return next();
            return res.status(403).end();
        };
        admin.get('/users', (req, res) => res.end());
        app.use('/admin', isAdmin, admin);
    """})
    r = route(m, "GET", "/admin/users")
    assert r.auth == "role" and r.guards[0].applied_at == "include"


def test_middleware_after_a_mount_does_not_protect_it() -> None:
    m = model_of({"server.js": """
        const express = require('express');
        const app = express();
        const api = express.Router();
        api.get('/data', (req, res) => res.end());
        app.use('/api', api);
        app.use((req, res, next) => req.session.userId ? next() : res.status(401).end());
    """})
    assert auth(m, "GET", "/api/data") == "none"


def test_esm_router_default_export_in_typescript() -> None:
    m = model_of({
        "src/routes/users.ts": """
            import { Router, Request, Response } from 'express';
            import { protect } from '../middleware/auth';
            const router = Router();
            router.get('/me', protect, (req: Request, res: Response) => res.json((req as any).user));
            export default router;
        """,
        "src/middleware/auth.ts": """
            import jwt from 'jsonwebtoken';
            export const protect = (req: any, res: any, next: any) => {
                const token = req.headers.authorization?.split(' ')[1];
                if (!token) return res.status(401).json({ message: 'Not authorized' });
                req.user = jwt.verify(token, process.env.JWT_SECRET as string);
                next();
            };
        """,
        "src/app.ts": """
            import express from 'express';
            import userRoutes from './routes/users';
            const app = express();
            app.use('/api/users', userRoutes);
        """,
    })
    assert auth(m, "GET", "/api/users/me") == "login"


def test_route_chains_and_path_arrays() -> None:
    m = model_of({"server.js": """
        const express = require('express');
        const app = express();
        const auth = (req, res, next) => req.session.userId ? next() : res.redirect('/login');
        app.route('/book').get((req, res) => res.end()).post(auth, (req, res) => res.end());
        app.get(['/a', '/b'], auth, (req, res) => res.end());
        app.get(`/page/${'x'}`, (req, res) => res.end());
    """})
    assert auth(m, "GET", "/book") == "none"
    assert auth(m, "POST", "/book") == "login"
    assert auth(m, "GET", "/a") == "login" and auth(m, "GET", "/b") == "login"
    route(m, "GET", "/page/{expr}")


def test_routes_registered_through_a_parameter_with_constructor_guards() -> None:
    """NodeGoat's shape: server.js calls routes(app, db); guards are `this.x = ...` on a constructor function."""
    m = model_of({
        "app/routes/session.js": SESSION,
        "app/routes/index.js": """
            const SessionHandler = require("./session");
            const index = (app, db) => {
                const sessionHandler = new SessionHandler(db);
                const isLoggedIn = sessionHandler.isLoggedInMiddleware;
                const isAdmin = sessionHandler.isAdminMiddleware;
                app.post("/login", sessionHandler.handleLogin);
                app.get("/dashboard", isLoggedIn, (req, res) => res.end());
                app.get("/benefits", isLoggedIn, (req, res) => res.end());
                /* The fix, never applied:
                app.get("/benefits", isLoggedIn, isAdmin, (req, res) => res.end());
                */
                app.get("/admin/panel", isLoggedIn, isAdmin, (req, res) => res.end());
            };
            module.exports = index;
        """,
        "server.js": """
            const express = require("express");
            const routes = require("./app/routes");
            const app = express();
            routes(app, {});
        """,
    })
    assert auth(m, "GET", "/dashboard") == "login"
    assert auth(m, "GET", "/benefits") == "login"          # the commented-out isAdmin doesn't count
    assert auth(m, "GET", "/admin/panel") == "role"
    assert auth(m, "POST", "/login") == "none"             # sets the session: the login endpoint, not a check


def test_auth_packages() -> None:
    m = model_of({"server.js": """
        const express = require('express');
        const { expressjwt } = require('express-jwt');
        const passport = require('passport');
        const app = express();
        app.get('/a', expressjwt({ secret: 's', algorithms: ['HS256'] }), (req, res) => res.end());
        app.get('/b', passport.authenticate('jwt', { session: false }), (req, res) => res.end());
        app.post('/login', passport.authenticate('local'), (req, res) => res.end());
    """})
    assert route(m, "GET", "/a").guards[0].confidence == "high"
    assert auth(m, "GET", "/b") == "login"
    assert auth(m, "POST", "/login") == "none"             # passport 'local' IS the login endpoint


def test_decode_without_verify_is_flagged() -> None:
    m = model_of({"server.js": """
        const express = require('express');
        const jwt = require('jsonwebtoken');
        const app = express();
        function auth(req, res, next) {
            const claims = jwt.decode(req.headers.authorization);
            if (!claims) return res.status(401).end();
            req.user = claims; next();
        }
        app.get('/orders', auth, (req, res) => res.end());
    """})
    g = route(m, "GET", "/orders").guards[0]
    assert g.kind == "login" and g.verifies_token is False


def test_verifying_without_ever_rejecting_is_not_a_guard() -> None:
    """Juice Shop's updateAuthenticatedUsers: verifies a token if present, always calls next()."""
    m = model_of({"server.js": """
        const express = require('express');
        const jwt = require('jsonwebtoken');
        const app = express();
        const track = () => (req, res, next) => {
            const token = req.cookies.token;
            if (token) { jwt.verify(token, 'pub', (err, decoded) => { if (!err) users.put(token, decoded); }); }
            next();
        };
        app.use(track());
        app.get('/anything', (req, res) => res.end());
    """})
    assert auth(m, "GET", "/anything") == "none"


def test_deny_all_and_guard_only_route_before_a_generated_handler() -> None:
    m = model_of({"server.ts": """
        import express from 'express';
        import * as security from './insecurity';
        const app = express();
        app.get('/api/Users', security.isAuthorized());
        app.put('/api/Users/:id', security.denyAll());
    """, "insecurity.ts": """
        import expressJwt from 'express-jwt';
        export const isAuthorized = () => expressJwt(({ secret: 'pub' }) as any);
        export const denyAll = () => expressJwt({ secret: '' + Math.random() } as any);
    """})
    assert auth(m, "GET", "/api/Users") == "login"
    assert auth(m, "PUT", "/api/Users/:id") == "deny_all"


def test_handler_that_refuses_with_next_error_is_a_login_check() -> None:
    m = model_of({"server.js": """
        const express = require('express');
        const app = express();
        app.get('/profile', (req, res, next) => {
            const user = sessions.get(req.cookies.token);
            if (!user) { next(new Error('Blocked illegal activity')); return; }
            res.json(user);
        });
    """})
    assert auth(m, "GET", "/profile") == "login"


def test_settings_reads_snippets_static_and_non_auth_packages() -> None:
    m = model_of({
        "server.js": """
            const express = require('express');
            const helmet = require('helmet');
            const app = express();
            app.use(helmet.frameguard());
            const env = app.get('env');
            app.use(express.static('public'));
            app.use((err, req, res, next) => res.status(500).end());
            app.get('/x', (req, res) => res.end());
        """,
        "data/codefixes/challenge_1.ts": "app.get('/rest/secret', (req, res) => res.end())\n",
        "web/src/api.ts": "export const load = () => api.get('/api/items');\n",
    })
    assert {r.path for r in m.routes} == {"/x", "/{path}"}
    assert auth(m, "GET", "/x") == "none"
    assert route(m, "GET", "/{path}").public_reason == "static files"


def test_async_wrapper_points_at_the_real_handler() -> None:
    m = model_of({"server.js": """
        const express = require('express');
        const { list } = require('./orders');
        const app = express();
        const asyncHandler = fn => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
        app.get('/orders', asyncHandler(list));
    """, "orders.js": """
        exports.list = async (req, res) => res.json(await db.all());
    """})
    assert route(m, "GET", "/orders").handler.path == "orders.js"


def test_conditional_registration_and_unknown_named_guard() -> None:
    m = model_of({"server.js": """
        const express = require('express');
        const { requireAuth } = require('some-internal-sdk');
        const app = express();
        if (process.env.NODE_ENV !== 'production') {
            app.get('/debug/state', (req, res) => res.end());
        }
        app.get('/settings', requireAuth, (req, res) => res.end());
    """})
    assert route(m, "GET", "/debug/state").conditional is True
    g = route(m, "GET", "/settings").guards[0]
    assert g.kind == "login" and g.confidence in ("medium", "low")


def test_webhook_signature_evidence() -> None:
    m = model_of({"server.js": """
        const express = require('express');
        const stripe = require('stripe')(process.env.KEY);
        const app = express();
        app.post('/webhooks/stripe', express.raw({ type: 'application/json' }), (req, res) => {
            const event = stripe.webhooks.constructEvent(req.body, req.headers['stripe-signature'], 'whsec');
            res.end();
        });
        app.post('/webhooks/github', (req, res) => res.end());
    """})
    assert "verifies_signature" in route(m, "POST", "/webhooks/stripe").handler_facts
    assert "verifies_signature" not in route(m, "POST", "/webhooks/github").handler_facts


def test_unmounted_router_is_listed_with_a_partial_warning() -> None:
    m = model_of({"routes/extra.js": """
        const router = require('express').Router();
        router.get('/thing', (req, res) => res.end());
        module.exports = router;
    """})
    route(m, "GET", "/thing")
    assert any(u.partial for u in m.unresolved)


def test_handler_that_reissues_the_token_after_checking_it_is_still_a_login_check() -> None:
    m = model_of({"server.js": """
        const express = require('express');
        const jwt = require('jsonwebtoken');
        const app = express();
        app.post('/profile', (req, res, next) => {
            const me = sessions.get(req.cookies.token);
            if (!me) { next(new Error('Blocked illegal activity')); return; }
            me.name = req.body.name;
            res.cookie('token', jwt.sign(me, KEY));
            res.json(me);
        });
        app.post('/login', (req, res, next) => {
            const user = users.check(req.body.email, req.body.password);
            if (!user) { next(new Error('bad login')); return; }
            res.json({ token: jwt.sign(user, KEY) });
        });
    """})
    assert auth(m, "POST", "/profile") == "login"
    assert auth(m, "POST", "/login") == "none"


def test_typescript_role_middleware_after_login() -> None:
    m = model_of({"auth.ts": """
        import jwt from 'jsonwebtoken';
        export function requireAuth(req: any, res: any, next: any) {
          try { (req as any).user = jwt.verify(req.headers.authorization, KEY); next(); }
          catch { return res.status(401).json({ error: 'bad token' }); }
        }
        export const requireAdmin = (req: any, res: any, next: any) => {
          if ((req as any).user?.role !== 'admin') return res.status(403).json({ error: 'forbidden' });
          next();
        };
        export function whoami(req: any, res: any, next: any) {
          if (!(req as AuthedRequest).user) return res.status(401).end();
          next();
        }
    """, "server.ts": """
        import express from 'express';
        import { requireAuth, requireAdmin, whoami } from './auth';
        const app = express();
        app.delete('/admin/users/:id', requireAuth, requireAdmin, (req, res) => res.json({}));
        app.get('/me', whoami, (req, res) => res.json({}));
    """})
    assert auth(m, "DELETE", "/admin/users/:id") == "role"
    assert auth(m, "GET", "/me") == "login"
