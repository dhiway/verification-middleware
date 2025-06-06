import {
    Entity,
    PrimaryColumn,
    Column,
    BeforeInsert,
    CreateDateColumn,
    UpdateDateColumn,
    Unique,
} from 'typeorm';
import { v4 as uuidv4 } from 'uuid';

@Entity()
export class Logs {
    @BeforeInsert()
    generateId() {
        if (!this.id) {
            // Add "c" prefix to identify this ID as a credential ID
            this.id = 'l' + uuidv4();
        }
    }
    @PrimaryColumn()
    id?: string;


    @Column({ default: null, nullable: true })
    orgid?: string;

    @Column({ default: null, nullable: true })
    orgname?: string;

    @Column({ default: null, nullable: true })
    vcid?: string;

    @CreateDateColumn({ name: 'created_at' })
    createdAt?: Date;

}
