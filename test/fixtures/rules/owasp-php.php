<?php
// Examples for rules/owasp-php.yaml. Unsafe on purpose; nothing runs this file.
function hello() {
    // ruleid: levi.php.reflected-xss
    echo "<p>Hello " . $_GET["name"] . "</p>";
    $name = str_replace("<script>", "", $_GET["name"]);
    // ruleid: levi.php.reflected-xss
    $html .= "<pre>Hello {$name}</pre>";
    // ruleid: levi.php.reflected-xss
    print(trim($_POST["name"]));
    // ok: levi.php.reflected-xss
    echo "<p>Hello " . htmlspecialchars($_GET["name"]) . "</p>";
    $safe = htmlspecialchars($_GET["name"]);
    // ok: levi.php.reflected-xss
    $html .= "<pre>Hello {$safe}</pre>";
    // ok: levi.php.reflected-xss
    echo "<p>Page " . (int) $_GET["page"] . "</p>";
    // ok: levi.php.reflected-xss
    echo json_encode($_GET["name"]);
    // ok: levi.php.reflected-xss
    $query = $_GET["q"];
    // ok: levi.php.reflected-xss
    echo $labels[$_GET["lang"]];
}

function sorted() {
    $order = $_GET["order"];
    if (!in_array($order, ["name", "date"], true)) {
        return;
    }
    // ok: levi.php.reflected-xss
    echo "<p>Sorted by $order</p>";
}

function go($request) {
    // ruleid: levi.php.open-redirect
    header("Location: " . $_GET["next"]);
    $next = $_REQUEST["next"];
    // ruleid: levi.php.open-redirect
    header("location: $next");
    // ruleid: levi.php.open-redirect
    return redirect($request->input("next"));
    // ok: levi.php.open-redirect
    header("Location: /shop?page=" . $_GET["page"]);
    // ok: levi.php.open-redirect
    header("Location: " . $base . "?page=" . $_GET["page"]);
    // ok: levi.php.open-redirect
    header("Location: " . $pages[$_GET["next"]]);
    // ok: levi.php.open-redirect
    header("X-Name: " . $_GET["name"]);
    // ok: levi.php.open-redirect
    return redirect("/home");
}

function guarded() {
    if (preg_match("/http:\/\//i", $_GET["next"])) {
        exit;
    }
    // A list of what is not allowed always misses something.
    // ruleid: levi.php.open-redirect
    header("Location: " . $_GET["next"]);
}

function checked() {
    $next = $_GET["next"];
    if (!preg_match("/^[a-z]+$/", $next)) {
        exit;
    }
    // ok: levi.php.open-redirect
    header("Location: " . $next);
}

function sameSite() {
    $next = $_GET["next"];
    if (parse_url($next, PHP_URL_HOST) !== "shop.example.com") {
        exit;
    }
    // ok: levi.php.open-redirect
    header("Location: " . $next);
}

function page() {
    // ruleid: levi.php.file-inclusion
    include($_GET["page"]);
    $file = str_replace("../", "", $_GET["page"]);
    // ruleid: levi.php.file-inclusion
    require_once "pages/" . $file . ".php";
    // ok: levi.php.file-inclusion
    include("pages/home.php");
    // ok: levi.php.file-inclusion
    include($pages[$_GET["page"]]);
}

function listed() {
    $file = $_GET["page"];
    if (!in_array($file, ["home.php", "about.php"])) {
        exit;
    }
    // ok: levi.php.file-inclusion
    include($file);
}

function upload($request) {
    $target = "uploads/" . basename($_FILES["photo"]["name"]);
    // ruleid: levi.php.upload-file-name
    move_uploaded_file($_FILES["photo"]["tmp_name"], $target);
    $file = $request->file("photo");
    // ruleid: levi.php.upload-file-name
    $file->move("uploads", $file->getClientOriginalName());
    // ok: levi.php.upload-file-name
    move_uploaded_file($_FILES["photo"]["tmp_name"], "uploads/" . bin2hex(random_bytes(16)) . ".jpg");
    // ok: levi.php.upload-file-name
    $file->move("uploads", $file->hashName());
}

function checkedUpload() {
    $name = $_FILES["photo"]["name"];
    $ext = strtolower(pathinfo($name, PATHINFO_EXTENSION));
    if (!in_array($ext, ["jpg", "png"])) {
        exit;
    }
    // ok: levi.php.upload-file-name
    move_uploaded_file($_FILES["photo"]["tmp_name"], "uploads/" . $name);
}

function login() {
    // ruleid: levi.php.predictable-token
    setcookie("shopSession", time());
    $_SESSION["last_id"]++;
    $value = md5($_SESSION["last_id"]);
    // ruleid: levi.php.predictable-token
    setcookie("shopSession", $value, 0, "/");
    // ruleid: levi.php.predictable-token
    $resetToken = md5(uniqid(rand(), true));
    // ok: levi.php.predictable-token
    setcookie("shopSession", bin2hex(random_bytes(32)), time() + 3600, "/", "", true, true);
    // ok: levi.php.predictable-token
    $resetToken = bin2hex(random_bytes(32));
    // ok: levi.php.predictable-token
    $token = md5(uniqid(random_bytes(16), true));
    // ok: levi.php.predictable-token
    setcookie("lastVisit", time());
    // ok: levi.php.predictable-token
    $token = make_token($user, time() + 3600);
    // ok: levi.php.predictable-token
    $started = time();
}

function guestbook($db, $statement) {
    $result = mysqli_query($db, "SELECT name, comment, visits FROM guestbook");
    while ($row = mysqli_fetch_row($result)) {
        $name = $row[0];
        // ruleid: levi.php.stored-xss
        $list .= "<div>Name: {$name}</div>";
        $safe = htmlspecialchars($row[0]);
        // ok: levi.php.stored-xss
        $list .= "<div>Name: {$safe}</div>";
    }
    $user = $statement->fetch();
    // ruleid: levi.php.stored-xss
    echo "<h1>" . $user["name"] . "</h1>";
    // ok: levi.php.stored-xss
    echo "<h1>" . htmlspecialchars($user["name"]) . "</h1>";
    // ok: levi.php.stored-xss
    echo "<p>Visits: " . (int) $user["visits"] . "</p>";
    // ok: levi.php.stored-xss
    echo "<p>Number " . $user["id"] . "</p>";
    // ok: levi.php.stored-xss
    echo json_encode($user);
}
