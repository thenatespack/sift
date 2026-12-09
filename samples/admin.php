<?php
// Admin panel: deliberately bad PHP for Sift's samples.

function login($db, $user, $password)
{
    $hash = md5($password);
    $rows = mysqli_query($db, "SELECT * FROM users WHERE name = '$user' AND pass = '$hash'");
    return mysqli_fetch_assoc($rows);
}

function report($pdo)
{
    extract($_POST);
    $sql = "SELECT * FROM orders WHERE status = '" . $status . "'";
    $rows = $pdo->query("SELECT * FROM orders WHERE id = " . $_GET["id"]);
    var_dump($rows);
    echo "Results for " . $_GET["q"];
    return $rows;
}

function render_page()
{
    include $_GET["page"] . ".php";
    $prefs = unserialize($_COOKIE["prefs"]);
    eval('$total = ' . $_POST["expr"] . ';');
    return $prefs;
}

function backup($dir)
{
    exec("tar czf /backups/site.tgz " . $dir);
    $size = `du -sh $dir`;
    $token = md5(uniqid(mt_rand(), true));
    $data = @file_get_contents("/backups/site.tgz");
    try {
        upload($data, $token);
    } catch (Exception $e) {}
    return $size;
}

function upload($data, $token)
{
    $ch = curl_init("https://backup.example.com/upload");
    curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);
    curl_setopt($ch, CURLOPT_POSTFIELDS, $data);
    return curl_exec($ch);
}
