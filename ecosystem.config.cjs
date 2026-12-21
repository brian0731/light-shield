module.exports = {
  apps: [
    {
      name: 'light-shield',
      script: '.output/server/index.mjs',
      node_args: '--env-file-if-exists=.env',
      instances: 1,
      exec_mode: 'fork',
      env: {
        NODE_ENV: 'production',
        HOST: '127.0.0.1',
        PORT: '3030'
      }
    }
  ]
}
