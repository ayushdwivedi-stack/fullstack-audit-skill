"""Offline Spring Boot recon regression tests."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "fullstack-audit" / "scripts"))
import recon


class SpringReconTest(unittest.TestCase):
    def test_manifests(self):
        for name, content in [
            ("pom.xml", "<groupId>org.springframework.boot</groupId>"),
            ("build.gradle", "id 'org.springframework.boot'"),
            ("build.gradle.kts", 'id("org.springframework.boot")'),
        ]:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                (root / name).write_text(content, encoding="utf-8")
                self.assertIn("Spring Boot", recon.detect_stack(root, list(recon.walk(root)))["technologies"])

    def test_routes(self):
        source = """
@RestController
@RequestMapping("/api/users")
class Users {
    @GetMapping("/{id}")
    public void get() {}
    @PostMapping
    public void create() {}
    @RequestMapping(path = {"/a", "/b"}, method = RequestMethod.PUT)
    public void update() {}
    // @DeleteMapping("/ignored")
}
"""
        routes = recon.spring_routes(source, "Users.java")
        self.assertEqual(
            {(r["route"], tuple(r["methods"])) for r in routes},
            {("/api/users/{id}", ("GET",)), ("/api/users", ("POST",)),
             ("/api/users/a", ("PUT",)), ("/api/users/b", ("PUT",))},
        )

    def test_kotlin_routes(self):
        source = """
import org.springframework.web.bind.annotation.*

@RestController
@RequestMapping("/api/users")
class UsersController(private val service: UserService) {
    @GetMapping("/{id}")
    fun get(): String = "ok"

    @PostMapping
    fun create(): String = "ok"

    @RequestMapping(path = ["/a", "/b"], method = [RequestMethod.PUT, RequestMethod.PATCH])
    fun update(): String = "ok"

    @DeleteMapping(value = ["/old", Paths.LEGACY])
    fun delete(): String = "ok"

    // @GetMapping("/ignored")
    /* outer /* inner */ @GetMapping("/also-ignored") */
}
"""
        routes = recon.spring_routes(source, "UsersController.kt")
        self.assertEqual(
            {(r["route"], tuple(r["methods"])) for r in routes},
            {("/api/users/{id}", ("GET",)), ("/api/users", ("POST",)),
             ("/api/users/a", ("PUT", "PATCH")), ("/api/users/b", ("PUT", "PATCH")),
             ("/api/users/old", ("DELETE",)), ("/api/users/(dynamic path)", ("DELETE",))},
        )

    def test_kotlin_dynamic_and_unrelated(self):
        # No Spring import: same-named custom annotations are not Spring routes.
        unrelated = """
annotation class GetMapping(val value: String)
class Plain {
    @GetMapping("/not-a-route")
    fun get() {}
}
"""
        self.assertEqual(recon.spring_routes(unrelated, "Plain.kt"), [])

        dynamic = """
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RestController

@RestController
@RequestMapping(Paths.BASE)
class DynamicController {
    @GetMapping("/v$version/items")
    fun items() {}

    @GetMapping(Paths.ITEM)
    fun item() {}
}
"""
        routes = recon.spring_routes(dynamic, "DynamicController.kt")
        self.assertEqual(
            [r["route"] for r in routes],
            ["/(dynamic path)/(dynamic path)", "/(dynamic path)/(dynamic path)"],
        )

    def test_kotlin_alias_fully_qualified_and_second_class(self):
        source = """
import org.springframework.web.bind.annotation.GetMapping as Get
import org.springframework.web.bind.annotation.RequestMapping

@RequestMapping(value = ["/api", "/v1"])
class FirstController {
    @Get("/ping")
    fun ping() {}

    @org.springframework.web.bind.annotation.PostMapping("/pong")
    fun pong() {}
}

class SecondController {
    @Get("/standalone")
    fun standalone() {}
}
"""
        routes = recon.spring_routes(source, "Controllers.kt")
        self.assertEqual(
            {(r["route"], tuple(r["methods"])) for r in routes},
            {("/api/ping", ("GET",)), ("/v1/ping", ("GET",)),
             ("/api/pong", ("POST",)), ("/v1/pong", ("POST",)),
             ("/standalone", ("GET",))},
        )

    def test_kotlin_find_routes_and_hotspot_leads(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            controller = root / "UsersController.kt"
            controller.write_text(
                "import org.springframework.web.bind.annotation.GetMapping\n"
                "import org.springframework.web.bind.annotation.RequestMapping\n"
                "import org.springframework.web.bind.annotation.RestController\n\n"
                "@RestController\n"
                '@RequestMapping("/api/users")\n'
                "class UsersController {\n"
                '    @GetMapping("/{id}")\n'
                "    fun get(): String = \"ok\"\n"
                "}\n",
                encoding="utf-8",
            )
            plain = root / "Plain.kt"
            plain.write_text(
                'class Plain {\n    @GetMapping("/nope")\n    fun get() {}\n}\n',
                encoding="utf-8",
            )
            files = [controller, plain]
            texts = {p: p.read_text(encoding="utf-8") for p in files}
            routes = recon.find_routes(root, files, texts)["backend"]
            self.assertEqual(
                [(r["route"], r["methods"]) for r in routes],
                [("/api/users/{id}", ["GET"])],
            )

            risky = root / "Risky.kt"
            risky.write_text(
                "class Risky {\n"
                "    fun chain(http: Any) { http.authorize(anyRequest, permitAll) }\n"
                '    @PreAuthorize("hasRole(\\"ADMIN\\")")\n'
                "    fun admin() {}\n"
                '    fun query(em: Any, id: String) = em.createQuery("select u from User u where u.id = $id")\n'
                "    fun load(stream: ObjectInputStream) = stream.readObject()\n"
                "}\n",
                encoding="utf-8",
            )
            hotspots = recon.scan_hotspots(
                root, [risky], {risky: risky.read_text(encoding="utf-8")}, 30)
            rule_ids = set(hotspots["hits"])
            self.assertTrue(
                {"spring-permit-all", "spring-method-auth",
                 "spring-query-template", "spring-deserialization"} <= rule_ids,
                rule_ids,
            )


if __name__ == "__main__":
    unittest.main()
