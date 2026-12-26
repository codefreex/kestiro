<?php

// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
//
// Runs the same steps with every library this package knows, against real
// databases that Kestiro records. The caller
// (cli/pkg/rewind/helpers_test.go) then checks the recorded changes and
// undoes the agents' work.

declare(strict_types=1);

use Doctrine\DBAL\DriverManager;
use Doctrine\ORM\EntityManager;
use Doctrine\ORM\Mapping as ORM;
use Doctrine\ORM\ORMSetup;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Database\Eloquent\Model;
use Kestiro\Session\AgentSession;

require __DIR__ . '/vendor/autoload.php';
require __DIR__ . '/../src/Statements.php';
require __DIR__ . '/../src/AgentSession.php';

function insert(string $who, string $kind, int $n): string
{
    return "INSERT INTO work(who, kind, n) VALUES ('$who', '$kind', $n)";
}

function change(string $who, int $n): string
{
    return "UPDATE work SET n = $n WHERE who = '$who' AND kind = 'person'";
}

/** $add($db, $kind, $n) and $update($db, $n) use what the work gets. */
function steps(string $who, object $db, callable $add, callable $update, ?callable $save = null): void
{
    $save ??= static fn () => null;
    $ses = 'proof.' . str_replace('/', '.', $who);
    if (!AgentSession::recording($db)) {
        throw new RuntimeException('recording is not on');
    }
    AgentSession::transaction($db, $ses, function (object $tx) use ($ses, $add): void {
        $add($tx, 'agent', 1);
        AgentSession::transaction($tx, "$ses.inner", fn (object $inner) => $add($inner, 'inner', 1));
        $add($tx, 'agent', 2);
    });
    try {
        AgentSession::transaction($db, $ses, function (object $tx) use ($add): void {
            $add($tx, 'lost', 1);
            throw new DomainException("the agent's work failed");
        });
        throw new RuntimeException('the failure was hidden');
    } catch (DomainException) {
        // as it should be
    }
    $add($db, 'person', 1);
    $save();
    AgentSession::transaction($db, $ses, fn (object $tx) => $update($tx, 99));
    $add($db, 'person', 1);
    $save();
    echo "proof $who\n";
}

/** The part of WordPress's database class that matters here: query() answers false when a statement fails. */
class wpdb
{
    public string $last_error = '';

    public function __construct(private mysqli $dbh)
    {
        mysqli_report(MYSQLI_REPORT_OFF);
    }

    public function query(string $q): int|bool
    {
        $r = $this->dbh->query($q);
        $this->last_error = $this->dbh->error;

        return is_bool($r) ? $r : $r->num_rows;
    }

    public function get_var(string $q): ?string
    {
        return $this->dbh->query($q)->fetch_row()[0];
    }

    public function close(): bool
    {
        return $this->dbh->close();
    }
}

#[ORM\Entity]
#[ORM\Table(name: 'work')]
class WorkEntity
{
    #[ORM\Id, ORM\Column, ORM\GeneratedValue(strategy: 'IDENTITY')]
    public ?int $id = null;

    public function __construct(#[ORM\Column] public string $who, #[ORM\Column] public string $kind, #[ORM\Column] public int $n)
    {
    }
}

class WorkModel extends Model
{
    protected $table = 'work';
    public $timestamps = false;
    protected $guarded = [];
}

$only = (string) getenv('PROOF_ONLY');
$run = function (string $lib, string $engine, callable $f) use ($only): void {
    $who = "php/$lib/$engine";
    if ($only !== '' && !str_contains($who, $only)) {
        return;
    }
    try {
        $f($who);
    } catch (Throwable $e) {
        echo "failed $who: " . $e::class . " {$e->getMessage()} | " . implode(' | ', array_slice(explode("\n", $e->getTraceAsString()), 0, 8)) . "\n";
    }
};

foreach (['postgresql' => 'PROOF_PG', 'mysql' => 'PROOF_MYSQL', 'mariadb' => 'PROOF_MARIADB', 'sqlite' => 'PROOF_SQLITE'] as $engine => $var) {
    $url = (string) getenv($var);
    if ($url === '') {
        continue;
    }
    $u = $engine === 'sqlite' ? [] : parse_url($url);
    $name = ltrim($u['path'] ?? '', '/');
    // The test servers sign their own certificates.
    $tls = in_array($engine, ['mysql', 'mariadb'], true) ? [PDO::MYSQL_ATTR_SSL_CA => '/etc/ssl/certs/ca-certificates.crt', PDO::MYSQL_ATTR_SSL_VERIFY_SERVER_CERT => false] : [];
    $pdo = fn (array $o = []) => match ($engine) {
        'sqlite' => new PDO("sqlite:$url", null, null, $o),
        'postgresql' => new PDO("pgsql:host={$u['host']};port={$u['port']};dbname=$name;sslmode=require", $u['user'], $u['pass'], $o),
        default => new PDO("mysql:host={$u['host']};port={$u['port']};dbname=$name", $u['user'], $u['pass'], $o + $tls),
    };
    $sql = fn (string $who, string $method) => [fn (object $db, string $kind, int $n) => $db->$method(insert($who, $kind, $n)), fn (object $db, int $n) => $db->$method(change($who, $n))];

    $run('pdo', $engine, fn (string $who) => steps($who, $pdo(), ...$sql($who, 'exec')));
    $run('pdo-silent', $engine, fn (string $who) => steps($who, $pdo([PDO::ATTR_ERRMODE => PDO::ERRMODE_SILENT]), ...$sql($who, 'exec')));
    if ($engine === 'mysql' || $engine === 'mariadb') {
        $mysqli = function () use ($u, $name): mysqli {
            $db = mysqli_init();
            $db->options(MYSQLI_OPT_SSL_VERIFY_SERVER_CERT, false);
            $db->real_connect($u['host'], $u['user'], $u['pass'], $name, $u['port'], null, MYSQLI_CLIENT_SSL | MYSQLI_CLIENT_SSL_DONT_VERIFY_SERVER_CERT);

            return $db;
        };
        $run('mysqli', $engine, fn (string $who) => steps($who, $mysqli(), ...$sql($who, 'query')));
        $run('wpdb', $engine, fn (string $who) => steps($who, new wpdb($mysqli()), ...$sql($who, 'query')));
        mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);
    }

    $run('laravel', $engine, function (string $who) use ($engine, $url, $u, $name, $tls): void {
        $capsule = new Capsule();
        $capsule->addConnection($engine === 'sqlite'
            ? ['driver' => 'sqlite', 'database' => $url]
            : ['driver' => $engine === 'postgresql' ? 'pgsql' : $engine, 'host' => $u['host'], 'port' => $u['port'], 'database' => $name, 'username' => $u['user'], 'password' => $u['pass'], 'sslmode' => 'require', 'options' => $tls]);
        $capsule->setAsGlobal();
        $capsule->bootEloquent();
        steps(
            $who,
            $capsule->getDatabaseManager(),
            fn (object $db, string $kind, int $n) => WorkModel::create(['who' => $who, 'kind' => $kind, 'n' => $n]),
            fn (object $db, int $n) => WorkModel::where('who', $who)->where('kind', 'person')->update(['n' => $n]),
        );
    });

    $doctrine = fn () => DriverManager::getConnection($engine === 'sqlite'
        ? ['driver' => 'pdo_sqlite', 'path' => $url]
        : ['driver' => $engine === 'postgresql' ? 'pdo_pgsql' : 'pdo_mysql', 'host' => $u['host'], 'port' => $u['port'], 'dbname' => $name, 'user' => $u['user'], 'password' => $u['pass'], 'sslmode' => 'require', 'driverOptions' => $tls]);
    $run('doctrine-dbal', $engine, fn (string $who) => steps(
        $who,
        $doctrine(),
        fn (object $db, string $kind, int $n) => $db->insert('work', ['who' => $who, 'kind' => $kind, 'n' => $n]),
        fn (object $db, int $n) => $db->update('work', ['n' => $n], ['who' => $who, 'kind' => 'person']),
    ));
    $run('doctrine-orm', $engine, function (string $who) use ($doctrine): void {
        $config = ORMSetup::createAttributeMetadataConfiguration([__DIR__], true);
        if (PHP_VERSION_ID >= 80400) {
            $config->enableNativeLazyObjects(true);
        }
        $connection = $doctrine();
        $em = new EntityManager($connection, $config);
        // Entities are written when the EntityManager decides to, not at persist.
        $add = function (object $em, string $kind, int $n) use ($who): void {
            $em->persist(new WorkEntity($who, $kind, $n));
        };
        $update = function (object $em, int $n) use ($who): void {
            foreach ($em->getRepository(WorkEntity::class)->findBy(['who' => $who, 'kind' => 'person']) as $w) {
                $w->n = $n;
            }
        };
        $ses = 'proof.' . str_replace('/', '.', $who);
        AgentSession::transaction($em, $ses, function (object $em) use ($ses, $add): void {
            $add($em, 'agent', 1);
            AgentSession::transaction($em, "$ses.inner", fn (object $inner) => $add($inner, 'inner', 1));
            $add($em, 'agent', 2);
        });
        try { // Doctrine closes an EntityManager whose work failed
            AgentSession::transaction(new EntityManager($connection, $config), $ses, function (object $em) use ($add): void {
                $add($em, 'lost', 1);
                $em->flush();
                throw new DomainException("the agent's work failed");
            });
        } catch (DomainException) {
            // as it should be
        }
        $add($em, 'person', 1);
        $em->flush();
        AgentSession::transaction($em, $ses, fn (object $em) => $update($em, 99));
        $add($em, 'person', 1); // not written yet when the agent's next work starts
        AgentSession::transaction($em, $ses, fn () => null);
        echo "proof $who\n";
    });
}
