<?php
// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

// The app's own connections with a look at each statement. They are used in
// place of PHP's classes of the same name, and they are those classes for
// everything else.

namespace Kestiro\Protect;

if (class_exists('PDO', false)) {
    trait Statements
    {
        private function look($sql)
        {
            $names = ['mysql' => 'mysql', 'pgsql' => 'postgres', 'sqlite' => 'sqlite', 'sqlsrv' => 'mssql', 'dblib' => 'mssql'];
            return Calls::statement($sql, $names[$this->getAttribute(\PDO::ATTR_DRIVER_NAME)] ?? '');
        }

        #[\ReturnTypeWillChange]
        public function query(string $query, ?int $fetchMode = null, mixed ...$fetchModeArgs)
        {
            $this->look($query);
            return parent::query(...func_get_args());
        }

        #[\ReturnTypeWillChange]
        public function exec(string $statement)
        {
            return parent::exec($this->look($statement));
        }

        #[\ReturnTypeWillChange]
        public function prepare(string $query, array $options = [])
        {
            return parent::prepare($this->look($query), $options);
        }
    }

    class PDO extends \PDO
    {
        use Statements;
    }

    // From PHP 8.4 on, each database has a class of its own.
    foreach (['Mysql', 'Pgsql', 'Sqlite', 'Dblib', 'Odbc', 'Firebird'] as $kestiroName) {
        if (class_exists('Pdo\\' . $kestiroName, false)) {
            eval('namespace Kestiro\Protect; class Pdo' . $kestiroName . ' extends \Pdo\\' . $kestiroName . ' { use Statements; }');
        }
    }
    unset($kestiroName);
}

if (class_exists('mysqli', false)) {
    class Mysqli extends \mysqli
    {
        #[\ReturnTypeWillChange]
        public function query(string $query, int $result_mode = MYSQLI_STORE_RESULT)
        {
            return parent::query(Calls::mysql($query), $result_mode);
        }

        #[\ReturnTypeWillChange]
        public function real_query(string $query)
        {
            return parent::real_query(Calls::mysql($query));
        }

        #[\ReturnTypeWillChange]
        public function multi_query(string $query)
        {
            return parent::multi_query(Calls::mysql($query));
        }

        #[\ReturnTypeWillChange]
        public function prepare(string $query)
        {
            return parent::prepare(Calls::mysql($query));
        }

        // PHP requires the exact type here: this method is younger than the others.
        public function execute_query(string $query, ?array $params = null): \mysqli_result|bool
        {
            return parent::execute_query(Calls::mysql($query), $params);
        }
    }
}

if (class_exists('SQLite3', false)) {
    class SQLite3 extends \SQLite3
    {
        #[\ReturnTypeWillChange]
        public function query(string $query)
        {
            return parent::query(Calls::statement($query, 'sqlite'));
        }

        #[\ReturnTypeWillChange]
        public function querySingle(string $query, bool $entireRow = false)
        {
            return parent::querySingle(Calls::statement($query, 'sqlite'), $entireRow);
        }

        #[\ReturnTypeWillChange]
        public function exec(string $query)
        {
            return parent::exec(Calls::statement($query, 'sqlite'));
        }

        #[\ReturnTypeWillChange]
        public function prepare(string $query)
        {
            return parent::prepare(Calls::statement($query, 'sqlite'));
        }
    }
}
