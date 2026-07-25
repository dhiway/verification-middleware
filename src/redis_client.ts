import { createClient } from 'redis';

const { REDIS_URL } = process.env;

if (!REDIS_URL) {
    throw new Error('REDIS_URL environment variable is not set');
}

const client = createClient({ url: REDIS_URL });

client.connect();

client.on('error', (err: any) => {
    console.error('Redis error:', err);
});

export default client;
