// customErrors.ts

export class CustomError extends Error {
    statusCode: number;
    constructor(message: string, statusCode: number) {
        super(message);
        this.statusCode = statusCode;
        this.name = this.constructor.name;

        // Manually handle the stack trace if captureStackTrace is not available
        if (Error.captureStackTrace) {
            Error.captureStackTrace(this, this.constructor);
        } else {
            this.stack = (new Error(message)).stack;
        }
    }
}

export class ValidationError extends CustomError {
    constructor(message: string) {
        super(message, 400); // 400 Bad Request
    }
}

export class NotFoundError extends CustomError {
    constructor(message: string) {
        super(message, 404); // 404 Not Found
    }
}
